//! What a program that runs rounds unattended on one wallet takes from its options: the wallet, its nodes, and where
//! makers are met. They are `vortex-ng coinjoin`'s options, read and checked by the same code.

use std::path::Path;

use tokio::runtime::Runtime;
use vortex_ng_chain::CoreRpc;
use vortex_ng_channel::set::ChannelSet;
use vortex_ng_core::bitcoin::Network;
use vortex_ng_ln::lnd::Lnd;
use vortex_ng_nostr::socks::Outbound;
use vortex_ng_round::{Failure, Host};
use vortex_ng_wallet::file::WalletFile;

use crate::args::Args;
use crate::market::{Command, Meeting, RPC_OPTIONS, meeting, node};
use crate::tor::Way;
use crate::{lightning, wallet};

/// The options that take a value.
pub fn options() -> Vec<&'static str> {
    let mut names = vec![
        "wallet",
        "password-file",
        "relays",
        "directories",
        "bridge",
        "bridge-tokens",
        "irc",
        "proxy",
    ];
    names.extend(RPC_OPTIONS);
    names.extend(lightning::OPTIONS);
    names
}

/// The options that take none.
pub const FLAGS: [&str; 1] = ["direct"];

/// A wallet that is open, and how its rounds reach everything they need.
pub struct Session {
    args: Args,
    file: WalletFile,
    meeting: Meeting,
    outbound: Outbound,
}

impl Session {
    /// Check the options in `args` and open the wallet, asking for its password on the terminal unless
    /// `--password-file` names a file that holds it. The node's password must come from a file: nobody is there to
    /// type it when the node has restarted. And the wallet must be named by its own name: what a program keeps beside
    /// it goes by that name, so a link would hide it from whoever uses the other one.
    pub fn open(args: Args) -> Result<Session, Failure> {
        args.required("rpc-url").map_err(Failure::Usage)?;
        let path = args.required("wallet").map_err(Failure::Usage)?;
        if std::fs::symlink_metadata(path).is_ok_and(|meta| meta.is_symlink()) {
            return Err(Failure::Failed(format!(
                "{path} is a symbolic link: name the wallet file itself, here and in every other command on it"
            )));
        }
        if args.get("rpc-user").is_some() && args.get("rpc-password-file").is_none() {
            return Err(Failure::Usage(
                "with `--rpc-user`, give the node's password in `--rpc-password-file`".into(),
            ));
        }
        let meeting = meeting(&args)?;
        let file = wallet::open(&args)?;
        let network = file.network();
        if network == Network::Bitcoin {
            return Err(Failure::Failed(
                "mainnet is disabled in this pre-release: vortex-ng is unaudited".into(),
            ));
        }
        let way = Way::of(&args, Some(network))?;
        meeting.allowed_on(network, way.is_proxied())?;
        let outbound = way.outbound()?;
        Ok(Session {
            args,
            file,
            meeting,
            outbound,
        })
    }

    /// The options.
    pub fn args(&self) -> &Args {
        &self.args
    }

    /// The wallet.
    pub fn file(&self) -> &WalletFile {
        &self.file
    }

    /// Where the wallet file is.
    pub fn wallet_path(&self) -> Result<&Path, Failure> {
        let path = self.args.required("wallet").map_err(Failure::Usage)?;
        Ok(Path::new(path))
    }

    /// The Bitcoin node, logged in to now and checked to be on the wallet's network.
    pub fn node(&self) -> Result<CoreRpc, Failure> {
        node(&self.args, self.file.network())
    }

    /// The LND node, checked to be on the wallet's network.
    pub fn lnd(&self) -> Result<Lnd, Failure> {
        self.command().lnd()
    }

    /// The channels to the makers, for one round, connected on `runtime`.
    pub fn channels(&self, runtime: &Runtime) -> Result<ChannelSet, Failure> {
        self.command().channels(runtime)
    }

    fn command(&self) -> Command<'_> {
        Command {
            args: &self.args,
            network: self.file.network(),
            meeting: &self.meeting,
            outbound: &self.outbound,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    use super::*;

    #[test]
    fn what_nobody_may_run_unattended_is_refused_before_the_wallet_is_used() {
        let dir = std::env::temp_dir().join(format!(
            "vortex-ng-session-{:016x}",
            vortex_ng_core::tx::random_u64()
        ));
        std::fs::create_dir(&dir).unwrap();
        let file = |name: &str| dir.join(name).to_str().unwrap().to_string();
        let password = format!("{:016x}", vortex_ng_core::tx::random_u64());
        let secret = |name: &str, text: &str| {
            let mut options = std::fs::File::options();
            let new = options.write(true).create_new(true).mode(0o600);
            new.open(file(name))
                .unwrap()
                .write_all(text.as_bytes())
                .unwrap();
        };
        secret("password", &password);
        for (name, network) in [
            ("signet.json", Network::Signet),
            ("mainnet.json", Network::Bitcoin),
        ] {
            let wallet = WalletFile::generate(network, 12, 0).unwrap();
            secret(name, &wallet.seal(&password).unwrap());
        }
        std::os::unix::fs::symlink(file("signet.json"), file("link.json")).unwrap();
        let open = |wallet: &str, more: &[&str]| {
            let (wallet, password) = (file(wallet), file("password"));
            let mut given = vec!["--wallet", &wallet, "--password-file", &password];
            given.extend(["--rpc-url", "http://127.0.0.1:1", "--direct"]);
            given.extend(["--relays", "wss://relay.example"]);
            given.extend(more);
            let given: Vec<String> = given.iter().map(ToString::to_string).collect();
            Session::open(Args::parse(&given, &options(), &FLAGS).unwrap())
        };
        assert!(open("signet.json", &[]).is_ok());
        assert!(
            matches!(open("mainnet.json", &[]), Err(Failure::Failed(why)) if why.contains("mainnet is disabled"))
        );
        assert!(
            matches!(open("link.json", &[]), Err(Failure::Failed(why)) if why.contains("a symbolic link"))
        );
        // Nobody would be there to type the node's password after it has restarted.
        assert!(
            matches!(open("signet.json", &["--rpc-user", "u"]), Err(Failure::Usage(why)) if why.contains("`--rpc-password-file`"))
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
