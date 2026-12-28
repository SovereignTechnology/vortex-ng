//! The socket: one request per connection, then its status lines. Only this user can reach it.

use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::process::{Uid, geteuid};
use serde_json::json;
use vortex_ng_nostr::client::unix_now;

use crate::journal::{Journal, NotAdmitted, owner_only};
use crate::request::{IntentId, Limits, OpenIntent, Refused};
use crate::warn;
use crate::work::{Manner, plan};

/// Connections served at once.
const MAX_CONNECTIONS: usize = 32;
/// The longest request, in bytes.
const MAX_REQUEST: usize = 16 * 1024;
/// How long a request may take to arrive, and a line to be read.
const PATIENCE: Duration = Duration::from_secs(10);
/// How often a connection with nothing new is checked for being there still.
const CHECK: Duration = Duration::from_secs(1);

/// The socket at `path`, in a directory only this user can enter. One left there by a daemon that is gone is replaced.
pub(crate) fn bind(path: &Path) -> Result<UnixListener, String> {
    let shown = |e: &dyn std::fmt::Display| format!("{}: {e}", path.display());
    let dir = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    owner_only(dir)?;
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(shown(&e)),
        Ok(meta) => {
            if !meta.file_type().is_socket() || meta.uid() != geteuid().as_raw() {
                return Err(shown(&"something other than a socket of yours is there"));
            }
            match UnixStream::connect(path) {
                Ok(_) => return Err(shown(&"another program listens there")),
                Err(e) if e.kind() == ErrorKind::ConnectionRefused => {
                    std::fs::remove_file(path).map_err(|e| shown(&e))?;
                }
                // Too many open files here, say: that does not mean that nobody listens there.
                Err(e) => return Err(shown(&e)),
            }
        }
    }
    let listener = UnixListener::bind(path).map_err(|e| shown(&e))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| shown(&e))?;
    Ok(listener)
}

/// What every connection needs.
pub(crate) struct Desk {
    /// Only this user's programs are answered.
    pub(crate) owner: Uid,
    pub(crate) journal: Arc<Journal>,
    pub(crate) limits: Limits,
    pub(crate) manner: Manner,
    pub(crate) wallet: PathBuf,
    /// The connections whose request may still be taken on.
    pub(crate) undecided: Arc<AtomicUsize>,
}

/// Serve connections for as long as the daemon runs.
pub(crate) fn serve(listener: &UnixListener, desk: &Arc<Desk>) {
    let open = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        let stream = match stream {
            Ok(stream) => stream,
            Err(e) => {
                // Out of file descriptors, say: this does not get better by asking again at once.
                warn(format_args!("the socket: {e}"));
                std::thread::sleep(CHECK);
                continue;
            }
        };
        let left = Counted::one(&open);
        if open.load(Ordering::SeqCst) > MAX_CONNECTIONS {
            continue;
        }
        // From here on, before its thread runs: they come in the order in which the other side made them.
        let undecided = Counted::one(&desk.undecided);
        let desk = Arc::clone(desk);
        let started = std::thread::Builder::new()
            .name("connection".into())
            .spawn(move || {
                let _left = left;
                // A connection that breaks ends here; the request it brought goes on.
                let _ = answer(stream, &desk, undecided);
            });
        if let Err(e) = started {
            warn(format_args!("a connection could not be served: {e}"));
        }
    }
}

/// One connection more, and one less when it goes, however its thread ends.
struct Counted(Arc<AtomicUsize>);

impl Counted {
    fn one(all: &Arc<AtomicUsize>) -> Counted {
        all.fetch_add(1, Ordering::SeqCst);
        Counted(Arc::clone(all))
    }

    /// Whether there is no other.
    fn alone(&self) -> bool {
        self.0.load(Ordering::SeqCst) == 1
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The first line of `stream`, without its end.
fn request(stream: &mut UnixStream) -> std::io::Result<Vec<u8>> {
    let by = Instant::now() + PATIENCE;
    let mut line = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        let left = by.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(ErrorKind::TimedOut.into());
        }
        stream.set_read_timeout(Some(left))?;
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        let end = chunk[..n].iter().position(|b| *b == b'\n');
        line.extend_from_slice(&chunk[..end.unwrap_or(n)]);
        if line.len() > MAX_REQUEST {
            return Err(ErrorKind::InvalidData.into());
        }
        if end.is_some() {
            return Ok(line);
        }
    }
}

fn tell(stream: &mut UnixStream, line: &str) -> std::io::Result<()> {
    stream.write_all(format!("{line}\n").as_bytes())
}

/// The answer to a request that is not taken on. `failed` says that nothing runs under its id. It is not remembered:
/// the same request sent again later is looked at anew. Where something may run under the id, or run later, it is not
/// `sure`, and the line has an `error` and no state.
fn refusal(journal: &Journal, id: Option<&IntentId>, why: &str, sure: bool) -> String {
    match id {
        Some(id) if sure && journal.get(id).is_none() => {
            json!({"intent_id": id.as_str(), "state": "failed", "reason": why}).to_string()
        }
        Some(id) => json!({"intent_id": id.as_str(), "error": why}).to_string(),
        None => json!({"error": why}).to_string(),
    }
}

/// Whether the program at the other end is `user`'s.
fn is_run_by(stream: &UnixStream, user: Uid) -> bool {
    rustix::net::sockopt::socket_peercred(stream).is_ok_and(|peer| peer.uid == user)
}

fn answer(mut stream: UnixStream, desk: &Desk, undecided: Counted) -> std::io::Result<()> {
    // The socket's mode keeps the others out already, but not root.
    if !is_run_by(&stream, desk.owner) {
        return Ok(());
    }
    stream.set_write_timeout(Some(PATIENCE))?;
    let line = request(&mut stream)?;
    // Another connection may bring the same request, one that was given up on, say, and have it taken on after this one
    // was refused: what frees a place for it can come in between. So a refusal is the last word only if there is none.
    // Those are counted before the journal is read, which has what they brought once they count no more. One that is not
    // accepted yet is not counted: connections are accepted in the order they were made in, so whoever has this answer
    // made it later, and has that one's answer to wait for.
    let refuse = |id: Option<&IntentId>, why: &str, sure: bool| {
        let sure = sure && undecided.alone();
        refusal(&desk.journal, id, why, sure)
    };
    let intent = match OpenIntent::read(&line) {
        Ok(intent) => intent,
        Err(Refused { id, why }) => {
            let line = refuse(id.as_ref(), &why, true);
            drop(undecided);
            return tell(&mut stream, &line);
        }
    };
    let id = intent.id.clone();
    // A request that is known is taken up again whatever the limits say now.
    let known = desk.journal.get(&id).is_some();
    let within = if known {
        Ok(())
    } else {
        let plan = plan(&intent, &desk.manner, &desk.wallet, &desk.journal);
        desk.limits
            .check(&intent)
            .and_then(|()| plan.check().map_err(crate::text))
            .map_err(NotAdmitted::Refused)
    };
    let admitted = within.and_then(|()| {
        desk.journal
            .admit(intent, desk.limits.opens_per_day, unix_now())
    });
    let refused = match admitted {
        Ok(()) => None,
        Err(NotAdmitted::Refused(why)) => Some(refuse(Some(&id), &why, true)),
        Err(NotAdmitted::Unsure(why)) => Some(refuse(Some(&id), &why, false)),
    };
    drop(undecided);
    if let Some(line) = refused {
        return tell(&mut stream, &line);
    }
    let mut last: Option<String> = None;
    loop {
        match desk
            .journal
            .line_after(&id, last.as_deref(), CHECK, unix_now)
        {
            Some((line, ends)) => {
                tell(&mut stream, &line)?;
                if ends {
                    return Ok(());
                }
                last = Some(line);
            }
            None if hung_up(&stream) => return Ok(()),
            None => {}
        }
    }
}

/// Whether the other end has closed the connection. One that only ended its own sending is still there to be told.
fn hung_up(stream: &UnixStream) -> bool {
    let mut fds = [PollFd::new(stream, PollFlags::empty())];
    let now = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    poll(&mut fds, Some(&now)).is_ok()
        && fds[0].revents().intersects(PollFlags::HUP | PollFlags::ERR)
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader};
    use std::net::Shutdown;
    use std::os::unix::net::UnixDatagram;
    use std::thread::JoinHandle;

    use serde_json::Value;

    use super::*;
    use crate::journal::State;
    use crate::journal::tests::{Stuck, done, other, wallet};
    use crate::request::tests::{ID, example, intent, limits};

    fn desk(wallet: &Path) -> Arc<Desk> {
        desk_of(Arc::new(Journal::open(wallet).unwrap()), wallet, limits())
    }

    fn desk_of(journal: Arc<Journal>, wallet: &Path, limits: Limits) -> Arc<Desk> {
        Arc::new(Desk {
            owner: geteuid(),
            journal,
            limits,
            manner: Manner {
                makers: 3,
                min_makers: 3,
                wait: 15,
                fee_rate: None,
                max_maker_fee: None,
                allow_bondless_fees: false,
                strict_routes: false,
                avoid_used: false,
            },
            wallet: wallet.to_owned(),
            undecided: Arc::default(),
        })
    }

    /// A connection of its own that brings `request`, and what serves it.
    fn connect(desk: &Arc<Desk>, request: &Value) -> (UnixStream, JoinHandle<std::io::Result<()>>) {
        let (mut ours, theirs) = UnixStream::pair().unwrap();
        ours.write_all(format!("{request}\n").as_bytes()).unwrap();
        ours.set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        let (desk, undecided) = (Arc::clone(desk), Counted::one(&desk.undecided));
        let served = std::thread::spawn(move || answer(theirs, &desk, undecided));
        (ours, served)
    }

    /// Send `request` on a connection of its own; its answers, one by one.
    fn ask(desk: &Arc<Desk>, request: &Value) -> impl FnMut() -> Option<Value> + use<> {
        let mut lines = BufReader::new(connect(desk, request).0).lines();
        move || {
            let line = lines.next()?.unwrap();
            Some(serde_json::from_str(&line).unwrap())
        }
    }

    #[test]
    fn a_request_is_told_every_step_and_again_to_whoever_comes_back() {
        let wallet = wallet("serve");
        let desk = desk(&wallet);
        let mut first = ask(&desk, &example());
        assert_eq!(
            first().unwrap(),
            json!({"intent_id": ID, "state": "accepted"})
        );
        // The other side lost its connection, and asks again with the same id: nothing is started twice.
        let mut second = ask(&desk, &example());
        assert_eq!(second().unwrap()["state"], "accepted");
        desk.journal
            .update(&intent().id, |e| {
                e.state = State::Failed;
                e.reason = Some("no makers".into());
            })
            .unwrap();
        for answers in [&mut first, &mut second] {
            assert_eq!(
                answers().unwrap(),
                json!({"intent_id": ID, "state": "failed", "reason": "no makers"})
            );
            // That was the last word.
            assert_eq!(answers(), None);
        }
        assert_eq!(ask(&desk, &example())().unwrap()["state"], "failed");
        done(&wallet);
    }

    #[test]
    fn what_is_refused_has_failed_unless_something_may_run_under_its_id() {
        let wallet = wallet("refuse");
        let desk = desk(&wallet);
        let with = |name: &str, value: Value| {
            let mut request = example();
            request[name] = value;
            request
        };
        for (request, why) in [
            (
                with("capacity_sat", json!(2_000_001)),
                "limit of 2000000 sat",
            ),
            (with("max_fee_sat", json!(6_001)), "limit of 6000 sat"),
            (with("mixdepth", json!(5)), "mixdepth"),
            (with("extra", json!(5)), "unknown field"),
        ] {
            let answer = ask(&desk, &request)().unwrap();
            assert_eq!(answer["state"], "failed", "{request}");
            let reason = answer["reason"].as_str().unwrap();
            assert!(reason.contains(why), "{reason}");
        }
        assert_eq!(
            ask(&desk, &json!([1]))().unwrap(),
            json!({"error": "not a JSON object"})
        );
        // Its id is in use now: neither a changed request nor a broken one may read as "that one failed".
        assert_eq!(ask(&desk, &example())().unwrap()["state"], "accepted");
        for request in [with("mixdepth", json!(1)), with("extra", json!(5))] {
            let answer = ask(&desk, &request)().unwrap();
            assert_eq!(answer.get("state"), None, "{answer}");
            assert!(answer["error"].is_string());
        }
        assert_eq!(
            desk.journal.get(&intent().id).unwrap().state,
            State::Accepted
        );
        done(&wallet);
    }

    #[test]
    fn a_refusal_is_the_last_word_only_when_nothing_else_is_coming_in() {
        let wallet = wallet("coming");
        let desk = desk(&wallet);
        let mut broken = example();
        broken["extra"] = json!(5);
        let mut over = example();
        over["capacity_sat"] = json!(2_000_001);
        // Another connection has not been read yet, or not been decided on: it may bring the same request.
        let coming = Counted::one(&desk.undecided);
        for request in [&broken, &over] {
            let answer = ask(&desk, request)().unwrap();
            assert_eq!(answer["intent_id"], ID);
            assert!(
                answer["error"].is_string() && answer.get("state").is_none(),
                "{answer}"
            );
        }
        // What is taken on is told as ever, and counts no more from then on.
        let mut taken = ask(&desk, &other('2').to_json());
        assert_eq!(taken().unwrap()["state"], "accepted");
        drop(coming);
        for request in [&broken, &over] {
            assert_eq!(ask(&desk, request)().unwrap()["state"], "failed");
        }
        done(&wallet);
    }

    #[test]
    fn a_request_is_as_long_as_it_may_be_and_no_longer() {
        for (length, fits) in [(MAX_REQUEST, true), (MAX_REQUEST + 1, false)] {
            let (mut ours, mut theirs) = UnixStream::pair().unwrap();
            let writes = std::thread::spawn(move || {
                let mut line = vec![b' '; length];
                line.push(b'\n');
                // The other end may be gone before it has read all of it.
                let _ = ours.write_all(&line);
            });
            let read = request(&mut theirs).map(|line| line.len());
            assert_eq!(read.ok(), fits.then_some(length));
            drop(theirs);
            writes.join().unwrap();
        }
    }

    #[test]
    fn the_owners_limits_count_for_what_is_new() {
        let wallet = wallet("limits");
        let desk = desk(&wallet);
        assert_eq!(ask(&desk, &example())().unwrap()["state"], "accepted");
        // One a day.
        let second = other('2').to_json();
        let answer = ask(&desk, &second)().unwrap();
        assert_eq!(answer["state"], "failed");
        assert!(answer["reason"].as_str().unwrap().contains("a day"));
        // It was not remembered: with another limit it is taken on. And what was taken on before goes on being told,
        // whatever the limits are now.
        for (request, most_sat, state) in [
            (&second, 2_000_000, "accepted"),
            (&example(), 1, "accepted"),
            (&other('3').to_json(), 1, "failed"),
        ] {
            let limits = Limits {
                max_capacity_sat: most_sat,
                opens_per_day: 3,
                ..limits()
            };
            let desk = desk_of(Arc::clone(&desk.journal), &wallet, limits);
            assert_eq!(ask(&desk, request)().unwrap()["state"], state);
        }
        done(&wallet);
    }

    #[test]
    fn while_the_disk_may_say_otherwise_no_state_is_told() {
        let wallet = wallet("untold");
        let desk = desk(&wallet);
        // Not even that it has failed: it may be on the disk, and run later.
        let stuck = Stuck::new(&wallet, &intent().id);
        for _ in 0..2 {
            let mut answers = ask(&desk, &example());
            let answer = answers().unwrap();
            assert_eq!(answer["intent_id"], ID);
            assert!(answer["error"].is_string() && answer.get("state").is_none());
            assert_eq!(answers(), None);
        }
        drop(stuck);
        desk.journal.settle(&intent().id).unwrap();
        assert_eq!(ask(&desk, &example())().unwrap()["state"], "accepted");
        done(&wallet);
    }

    #[test]
    fn a_program_of_another_user_is_not_served() {
        let wallet = wallet("user");
        let desk = desk(&wallet);
        let strange = Arc::new(Desk {
            owner: Uid::from_raw(geteuid().as_raw() + 1),
            journal: Arc::clone(&desk.journal),
            limits: limits(),
            manner: desk.manner.clone(),
            wallet: wallet.clone(),
            undecided: Arc::default(),
        });
        let (mut ours, served) = connect(&strange, &example());
        // Closed with the request unread, which can show as an error here.
        assert_eq!(ours.read(&mut [0]).unwrap_or(0), 0);
        assert!(served.join().unwrap().is_ok());
        assert_eq!(desk.journal.get(&intent().id), None);
        done(&wallet);
    }

    #[test]
    fn a_connection_is_served_until_it_is_gone_and_no_longer() {
        let wallet = wallet("gone");
        let desk = desk(&wallet);
        // One has nothing more to say, and the other goes away.
        let (listens, heard) = connect(&desk, &example());
        listens.shutdown(Shutdown::Write).unwrap();
        let (goes, left) = connect(&desk, &example());
        let mut line = String::new();
        BufReader::new(&goes).read_line(&mut line).unwrap();
        assert!(line.contains("accepted"), "{line}");
        drop(goes);
        // Its place is free again without anything new to tell.
        let until = Instant::now() + Duration::from_secs(20);
        while !left.is_finished() {
            assert!(Instant::now() < until, "it keeps its place");
            std::thread::sleep(CHECK / 10);
        }
        std::thread::sleep(CHECK * 2);
        assert!(!heard.is_finished());
        desk.journal
            .update(&intent().id, |e| e.state = State::Failed)
            .unwrap();
        let lines: Vec<String> = BufReader::new(listens)
            .lines()
            .map(Result::unwrap)
            .collect();
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[1].contains("failed"), "{lines:?}");
        done(&wallet);
    }

    #[test]
    fn the_socket_is_for_its_owner_and_a_dead_one_is_replaced() {
        let wallet = wallet("socket");
        let dir = wallet.parent().unwrap();
        let path = dir.join("vortexd.sock");
        let listener = bind(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().mode();
        assert_eq!(mode & 0o777, 0o600);
        // Someone listens there: it is not taken away.
        assert!(bind(&path).unwrap_err().contains("listens"));
        drop(listener);
        drop(bind(&path).unwrap());
        // Nor is it when the connect fails for another reason than that nobody listens.
        std::fs::remove_file(&path).unwrap();
        let other = UnixDatagram::bind(&path).unwrap();
        let inode = std::fs::symlink_metadata(&path).unwrap().ino();
        assert!(bind(&path).is_err());
        assert_eq!(std::fs::symlink_metadata(&path).unwrap().ino(), inode);
        drop(other);
        // Never a file that is no socket, nor a directory others can enter.
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, "keep").unwrap();
        assert!(bind(&path).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "keep");
        std::fs::remove_file(&path).unwrap();
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o750)).unwrap();
        assert!(bind(&path).unwrap_err().contains("mode 700"));
        done(&wallet);
    }
}
