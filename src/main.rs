// stands in for the mdns a host or a network lacks: each job is its own subcommand, run by whatever starts the host's
// services
#![cfg_attr(windows, windows_subsystem = "windows")]

mod addr;
mod dns;
mod respond;

use std::process::ExitCode;

const USAGE: &str = "\
usage: herald <job>

  respond    answer one-shot mdns queries for this host's name (windows)
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["respond"] => {
            respond::run();
            ExitCode::FAILURE
        }
        ["-h" | "--help" | "help"] => {
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        _ => {
            eprint!("{USAGE}");
            ExitCode::from(2)
        }
    }
}
