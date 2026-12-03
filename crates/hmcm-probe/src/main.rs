//! hmcm-probe — Phase-0 platform capability probes (spec S18, S52.4).
//!
//! Each subcommand runs ONE real-machine probe and prints a JSON report on
//! stdout. Reports are committed to docs/probes/<slug>.md by the operator.
//! Probe list (beads): u5e, 00z, maj, mw3, n5w — see bead descriptions.

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("help");
    let result = match cmd {
        // implemented probes land here as modules are added
        "maj" => probes::maj::run(),
        "mw3" => probes::mw3::run(),
        "help" | "--help" | "-h" => {
            eprintln!(
                "hmcm-probe <probe>\n\
                 probes: maj mw3 u5e 00z n5w (see docs/probes/)"
            );
            return ExitCode::SUCCESS;
        }
        other => {
            eprintln!("unknown probe: {other}");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("probe {cmd} failed: {e}");
            ExitCode::FAILURE
        }
    }
}

mod ffi;
mod probes {
    pub mod maj;
    pub mod mw3;
}
