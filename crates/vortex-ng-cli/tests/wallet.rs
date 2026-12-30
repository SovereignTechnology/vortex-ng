//! The `vortex-ng wallet` commands, run as a user would run them: the built binary, files on disk, no
//! terminal.

// A test: a failed step should panic with its error.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use vortex_ng_core::bitcoin::Network;
use vortex_ng_core::offer::Pit;
use vortex_ng_core::tx::random_u64;
use vortex_ng_wallet::{PitWallet, Seed};

const WORDS: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

/// A directory of this test's own, removed afterwards.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Scratch {
        let dir = std::env::temp_dir().join(format!(
            "vortex-ng-cli-{name}-{}-{:016x}",
            std::process::id(),
            random_u64()
        ));
        std::fs::create_dir(&dir).unwrap();
        Scratch(dir)
    }

    fn path(&self, name: &str) -> String {
        self.0.join(name).to_str().unwrap().to_string()
    }

    /// A password file, with a password made up for this test.
    fn password(&self) -> String {
        self.secret("password", &format!("{:016x}", random_u64()))
    }

    /// A file only we can read, as secrets must be.
    fn secret(&self, name: &str, contents: &str) -> String {
        let path = self.path(name);
        std::fs::write(&path, contents).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Run `vortex-ng` with no terminal on its standard input.
fn vortex(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_vortex-ng"))
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

fn out(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

fn err(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).unwrap()
}

/// The addresses a listing printed (`<index>  <address>` lines).
fn listed(output: &Output) -> Vec<String> {
    assert!(output.status.success(), "{}", err(output));
    out(output)
        .lines()
        .skip(1)
        .map(|line| line.split_whitespace().nth(1).unwrap().to_string())
        .collect()
}

fn derived(
    words: &str,
    passphrase: &str,
    pit: Pit,
    mixdepth: u32,
    change: bool,
    count: u32,
) -> Vec<String> {
    let seed = Seed::from_mnemonic(words, passphrase, Network::Regtest).unwrap();
    let wallet = PitWallet::new(&seed, pit).unwrap();
    (0..count)
        .map(|i| {
            wallet
                .peek_address(mixdepth, change, i)
                .unwrap()
                .to_string()
        })
        .collect()
}

#[test]
fn an_error_cannot_steer_the_terminal() {
    // A name with escape codes in it stands for the words of a server.
    let steering = "\u{1b}[2J\rx\n";
    for args in [
        &[
            "wallet",
            "info",
            "--wallet",
            &format!("/nonexistent/{steering}"),
        ][..],
        &[steering][..],
    ] {
        let said = String::from_utf8(vortex(args).stderr).unwrap();
        let first = said.lines().next().unwrap();
        assert!(first.contains("?[2J?x?"), "{first:?}");
        assert!(!said.contains(['\u{1b}', '\r']), "{said:?}");
    }
}

#[test]
fn a_new_wallet_is_written_once_and_read_back() {
    let scratch = Scratch::new("new");
    let (wallet, password) = (
        scratch.path("wallet.json"),
        scratch.secret("pw", "hunter2 hunter2\n"),
    );

    let made = vortex(&[
        "wallet",
        "new",
        "--wallet",
        &wallet,
        "--network",
        "regtest",
        "--password-file",
        &password,
    ]);
    assert!(made.status.success(), "{}", err(&made));
    let printed = out(&made);
    let words = printed
        .lines()
        .find(|line| line.starts_with("  "))
        .expect("the seed words")
        .trim()
        .to_string();
    assert_eq!(words.split(' ').count(), 12);

    // The file: private, and without the words.
    assert_eq!(
        std::fs::metadata(&wallet).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let on_disk = std::fs::read_to_string(&wallet).unwrap();
    assert!(on_disk.contains("\"format\": \"vortex-ng-wallet\""));
    assert!(!on_disk.contains(&words));

    let info = vortex(&["wallet", "info", "--wallet", &wallet]);
    assert!(info.status.success(), "{}", err(&info));
    assert!(out(&info).contains("network:  regtest"));
    assert!(out(&info).contains("argon2id, 64 MiB, 3 passes"));

    // Its addresses are the ones the words derive, in every pit.
    let listing = vortex(&[
        "wallet",
        "addresses",
        "--wallet",
        &wallet,
        "--count",
        "3",
        "--password-file",
        &password,
    ]);
    assert_eq!(listed(&listing), derived(&words, "", Pit::Sw0, 0, false, 3));
    assert!(out(&listing).starts_with("sw0 mixdepth 0, receive addresses"));
    for (name, pit) in [("tr0", Pit::Tr0), ("wsh0", Pit::Wsh0)] {
        let listing = vortex(&[
            "wallet",
            "addresses",
            "--wallet",
            &wallet,
            "--pit",
            name,
            "--mixdepth",
            "2",
            "--change",
            "--count=2",
            "--password-file",
            &password,
        ]);
        assert_eq!(
            listed(&listing),
            derived(&words, "", pit, 2, true, 2),
            "{name}"
        );
    }

    // A second `new` or `restore` on the same path changes nothing.
    let mnemonic = scratch.secret("words", WORDS);
    for again in [
        vortex(&[
            "wallet",
            "new",
            "--wallet",
            &wallet,
            "--network",
            "regtest",
            "--password-file",
            &password,
        ]),
        vortex(&[
            "wallet",
            "restore",
            "--wallet",
            &wallet,
            "--network",
            "regtest",
            "--mnemonic-file",
            &mnemonic,
            "--password-file",
            &password,
        ]),
    ] {
        assert_eq!(again.status.code(), Some(1));
        assert!(err(&again).contains("never overwritten"), "{}", err(&again));
        assert_eq!(out(&again), "");
    }
    assert_eq!(std::fs::read_to_string(&wallet).unwrap(), on_disk);
}

#[test]
fn a_new_wallet_takes_over_no_claims_of_another() {
    let scratch = Scratch::new("claims");
    let (wallet, password) = (scratch.path("wallet.json"), scratch.password());
    let claims = format!("{wallet}.claims");
    let make = || {
        vortex(&[
            "wallet",
            "new",
            "--wallet",
            &wallet,
            "--network",
            "regtest",
            "--password-file",
            &password,
        ])
    };
    // Left behind by a wallet that is gone.
    std::fs::write(&claims, "address sw0 0 receive 1500\n").unwrap();
    let refused = make();
    assert_eq!(refused.status.code(), Some(1));
    assert!(
        err(&refused).contains("another wallet's"),
        "{}",
        err(&refused)
    );
    assert!(!std::path::Path::new(&wallet).exists());
    std::fs::remove_file(&claims).unwrap();
    assert!(make().status.success());
}

#[test]
fn restoring_gives_the_same_wallet() {
    let scratch = Scratch::new("restore");
    let password = scratch.secret("pw", "a password");
    let mnemonic = scratch.secret("words", &format!("{WORDS}\n"));
    let phrase = scratch.secret("phrase", "TREZOR\n");

    let plain = scratch.path("plain.json");
    let made = vortex(&[
        "wallet",
        "restore",
        "--wallet",
        &plain,
        "--network",
        "regtest",
        "--mnemonic-file",
        &mnemonic,
        "--birthday",
        "150",
        "--password-file",
        &password,
    ]);
    assert!(made.status.success(), "{}", err(&made));
    let expected = derived(WORDS, "", Pit::Sw0, 0, false, 2);
    assert!(out(&made).contains(&expected[0]), "{}", out(&made));
    assert!(out(&made).contains("vortex-ng balance"));
    assert!(!out(&made).contains("abandon"));
    let listing = vortex(&[
        "wallet",
        "addresses",
        "--wallet",
        &plain,
        "--count",
        "2",
        "--password-file",
        &password,
    ]);
    assert_eq!(listed(&listing), expected);
    assert!(out(&vortex(&["wallet", "info", "--wallet", &plain])).contains("birthday: block 150"));

    // With a BIP39 passphrase it is another wallet. Some lines of its claims file are back already, maybe not the last.
    let extended = scratch.path("extended.json");
    std::fs::write(format!("{extended}.claims"), "address sw0 0 receive 0\n").unwrap();
    let made = vortex(&[
        "wallet",
        "restore",
        "--wallet",
        &extended,
        "--network",
        "regtest",
        "--mnemonic-file",
        &mnemonic,
        "--bip39-passphrase-file",
        &phrase,
        "--password-file",
        &password,
    ]);
    assert!(made.status.success(), "{}", err(&made));
    assert!(out(&made).contains("vortex-ng balance"));
    let listing = vortex(&[
        "wallet",
        "addresses",
        "--wallet",
        &extended,
        "--count",
        "2",
        "--password-file",
        &password,
    ]);
    assert_eq!(
        listed(&listing),
        derived(WORDS, "TREZOR", Pit::Sw0, 0, false, 2)
    );
    assert_ne!(listed(&listing), expected);

    // Words that are not a mnemonic make no wallet.
    let wrong = scratch.secret("wrong", "abandon abandon abandon");
    let none = scratch.path("none.json");
    let made = vortex(&[
        "wallet",
        "restore",
        "--wallet",
        &none,
        "--network",
        "regtest",
        "--mnemonic-file",
        &wrong,
        "--password-file",
        &password,
    ]);
    assert_eq!(made.status.code(), Some(1));
    assert!(!std::path::Path::new(&none).exists());
}

#[test]
fn an_address_that_was_shown_is_marked_and_new_ones_can_be_had() {
    let scratch = Scratch::new("shown");
    let wallet = scratch.path("wallet.json");
    let password = scratch.password();
    let mnemonic = scratch.secret("words", WORDS);
    let made = vortex(&[
        "wallet",
        "restore",
        "--wallet",
        &wallet,
        "--network",
        "regtest",
        "--mnemonic-file",
        &mnemonic,
        "--password-file",
        &password,
    ]);
    assert!(made.status.success(), "{}", err(&made));
    let show = |more: &[&str]| {
        let mut args = vec!["wallet", "addresses", "--wallet", &wallet];
        args.extend(["--password-file", &password]);
        args.extend(more);
        vortex(&args)
    };
    let expected = derived(WORDS, "", Pit::Sw0, 0, false, 7);
    let marked = |output: &Output| {
        let lines = out(output);
        lines.matches("handed out before").count()
    };
    // `restore` has shown the first one, and knows of no other: they may have been used before.
    for (more, which, before, hint) in [
        (&["--count", "1"][..], 0..1, 1, true),
        (&["--count", "3"], 0..3, 1, true),
        (&["--count", "5"], 0..5, 3, false),
        (&["--new"], 5..6, 0, false),
        (&["--new", "--count", "1"], 6..7, 0, false),
        (&["--count", "7"], 0..7, 7, false),
    ] {
        let listing = show(more);
        let all = before == which.len();
        assert_eq!(listed(&listing), expected[which], "{more:?}");
        assert_eq!(marked(&listing), before, "{more:?}");
        assert_eq!(err(&listing).contains("--new"), all, "{more:?}");
        let hinted = err(&listing).contains("balance --pit sw0");
        assert_eq!(hinted, hint, "{more:?}");
    }
    // Nor is anything known of the other chains.
    for (more, pit) in [("--change", "sw0"), ("--pit=tr0", "tr0")] {
        let more: Vec<&str> = more.split('=').chain(["--count", "1"]).collect();
        let listing = show(&more);
        assert_eq!(marked(&listing), 0, "{more:?}");
        let hint = format!("balance --pit {pit}");
        assert!(err(&listing).contains(&hint), "{more:?}");
    }
    let too_many = show(&["--count", "200"]);
    assert_eq!(too_many.status.code(), Some(1));
    assert_eq!(out(&too_many), "");

    // One that cannot be written down is not shown.
    let claims = format!("{wallet}.claims");
    std::fs::remove_file(&claims).unwrap();
    std::fs::create_dir(&claims).unwrap();
    let refused = show(&[]);
    assert_eq!(refused.status.code(), Some(1));
    assert_eq!(out(&refused), "");
}

#[test]
fn a_bond_address_is_the_wallets() {
    let scratch = Scratch::new("bond");
    let (wallet, password) = (
        scratch.path("wallet.json"),
        scratch.secret("pw", "a password"),
    );
    let mnemonic = scratch.secret("words", WORDS);
    let made = vortex(&[
        "wallet",
        "restore",
        "--wallet",
        &wallet,
        "--network",
        "regtest",
        "--mnemonic-file",
        &mnemonic,
        "--password-file",
        &password,
    ]);
    assert!(made.status.success(), "{}", err(&made));

    let seed = Seed::from_mnemonic(WORDS, "", Network::Regtest).unwrap();
    let expected = PitWallet::new(&seed, Pit::Sw0)
        .unwrap()
        .bond_address(959)
        .unwrap()
        .to_string();
    let bond = vortex(&[
        "wallet",
        "bond-address",
        "--wallet",
        &wallet,
        "--locktime",
        "2099-12",
        "--password-file",
        &password,
    ]);
    assert!(bond.status.success(), "{}", err(&bond));
    // Only the address on standard output; the warning beside it.
    assert_eq!(out(&bond).trim_end(), expected);
    assert!(err(&bond).contains("cannot be moved before 2099-12-01"));
    assert!(!err(&bond).contains("has passed"));
    assert!(err(&bond).contains("years from now"), "{}", err(&bond));

    let past = vortex(&[
        "wallet",
        "bond-address",
        "--wallet",
        &wallet,
        "--locktime",
        "2020-01",
        "--password-file",
        &password,
    ]);
    assert!(past.status.success());
    assert!(err(&past).contains("has passed"));

    for locktime in ["2019-12", "2100-01", "2030-13", "2030-1", "30-01", "2030"] {
        let refused = vortex(&[
            "wallet",
            "bond-address",
            "--wallet",
            &wallet,
            "--locktime",
            locktime,
            "--password-file",
            &password,
        ]);
        assert_eq!(refused.status.code(), Some(2), "{locktime}");
        assert_eq!(out(&refused), "");
    }
}

#[test]
fn secrets_are_guarded() {
    let scratch = Scratch::new("guard");
    let (wallet, password) = (
        scratch.path("wallet.json"),
        scratch.secret("pw", "the password"),
    );
    let made = vortex(&[
        "wallet",
        "new",
        "--wallet",
        &wallet,
        "--network",
        "regtest",
        "--password-file",
        &password,
    ]);
    assert!(made.status.success(), "{}", err(&made));

    // The wrong password opens nothing and prints nothing.
    let other = scratch.secret("other", "another password");
    let refused = vortex(&[
        "wallet",
        "addresses",
        "--wallet",
        &wallet,
        "--password-file",
        &other,
    ]);
    assert_eq!(refused.status.code(), Some(1));
    assert_eq!(out(&refused), "");
    assert!(
        err(&refused).contains("wrong password"),
        "{}",
        err(&refused)
    );

    // A password file others can read is refused, before any wallet is made.
    let loose = scratch.secret("loose", "the password");
    std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o644)).unwrap();
    let unmade = scratch.path("unmade.json");
    let refused = vortex(&[
        "wallet",
        "new",
        "--wallet",
        &unmade,
        "--network",
        "regtest",
        "--password-file",
        &loose,
    ]);
    assert_eq!(refused.status.code(), Some(1));
    assert!(
        err(&refused).contains("readable by others"),
        "{}",
        err(&refused)
    );
    assert!(!std::path::Path::new(&unmade).exists());
    let empty = scratch.secret("empty", "\n");
    let refused = vortex(&[
        "wallet",
        "new",
        "--wallet",
        &unmade,
        "--network",
        "regtest",
        "--password-file",
        &empty,
    ]);
    assert_eq!(refused.status.code(), Some(1));
    assert!(!std::path::Path::new(&unmade).exists());

    // Without a terminal and without a file there is no password: nothing is made, nothing is read from a pipe.
    let refused = vortex(&["wallet", "new", "--wallet", &unmade, "--network", "regtest"]);
    assert_eq!(refused.status.code(), Some(1));
    assert!(err(&refused).contains("no terminal"), "{}", err(&refused));
    assert!(!std::path::Path::new(&unmade).exists());

    // Mainnet is off in this pre-release.
    for name in ["main", "mainnet", "bitcoin"] {
        let refused = vortex(&[
            "wallet",
            "new",
            "--wallet",
            &unmade,
            "--network",
            name,
            "--password-file",
            &password,
        ]);
        assert_eq!(refused.status.code(), Some(1), "{name}");
        assert!(
            err(&refused).contains("mainnet wallets are disabled"),
            "{}",
            err(&refused)
        );
        assert!(!std::path::Path::new(&unmade).exists());
    }

    // Something that is not a wallet file is said to be so, without asking for a password.
    let not_wallet = scratch.secret("notes", "just some notes");
    let refused = vortex(&["wallet", "addresses", "--wallet", &not_wallet]);
    assert_eq!(refused.status.code(), Some(1));
    assert!(
        err(&refused).contains("not a wallet file"),
        "{}",
        err(&refused)
    );
}

#[test]
fn a_command_that_is_not_understood_shows_the_usage() {
    let scratch = Scratch::new("usage");
    let wallet = scratch.path("wallet.json");
    let cases: [&[&str]; 9] = [
        &[],
        &["walet"],
        &["wallet"],
        &["wallet", "burn"],
        &["wallet", "new", "--network", "regtest"],
        &["wallet", "new", "--wallet", &wallet],
        &["wallet", "new", "--wallet", &wallet, "--network", "moon"],
        &[
            "wallet",
            "new",
            "--wallet",
            &wallet,
            "--network",
            "regtest",
            "--words",
            "13",
        ],
        &[
            "wallet",
            "new",
            "--wallet",
            &wallet,
            "--network",
            "regtest",
            "--mnemonic",
            WORDS,
        ],
    ];
    for args in cases {
        let refused = vortex(args);
        assert_eq!(
            refused.status.code(),
            Some(2),
            "{args:?}: {}",
            err(&refused)
        );
        assert!(err(&refused).contains("Usage:"), "{args:?}");
        assert!(!std::path::Path::new(&wallet).exists());
    }
    let version = vortex(&["--version"]);
    assert!(version.status.success() && out(&version).starts_with("vortex-ng "));
    assert!(out(&vortex(&["--help"])).contains("wallet bond-address"));
}
