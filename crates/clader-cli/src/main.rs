#[tokio::main]
async fn main() {
    let code = clader_cli::run_cli_from_args(std::env::args_os()).await;
    std::process::exit(code);
}
