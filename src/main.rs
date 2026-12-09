//! The `gmail-mcp` binary: `auth` signs in, and `serve` (the default) runs the MCP server on
//! stdin and stdout.

use std::process::ExitCode;

use gmail_mcp::cli::{self, Task};
use gmail_mcp::{auth, log, server};

fn main() -> ExitCode {
    match cli::parse(std::env::args_os().skip(1)) {
        Ok(Task::Auth { credentials }) => match auth::run(credentials.as_deref()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                log::error(error.reason());
                ExitCode::FAILURE
            }
        },
        Ok(Task::Serve) => match server::run() {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                log::error(error.reason());
                ExitCode::FAILURE
            }
        },
        Ok(Task::Version) => {
            log::info(concat!("gmail-mcp ", env!("CARGO_PKG_VERSION")));
            ExitCode::SUCCESS
        }
        Ok(Task::Help) => {
            log::info(cli::USAGE);
            ExitCode::SUCCESS
        }
        Err(error) => {
            log::error(error.reason());
            log::info(cli::USAGE);
            ExitCode::from(2)
        }
    }
}
