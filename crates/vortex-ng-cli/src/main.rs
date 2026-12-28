//! The `vortex-ng` command: see the library.

use std::process::ExitCode;

fn main() -> ExitCode {
    vortex_ng_cli::main_with(std::env::args_os().skip(1))
}
