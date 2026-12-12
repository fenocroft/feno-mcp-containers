use feno_mcp_containers::{Containers, tools};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    if std::env::args_os().any(|arg| arg == "--tools-json") {
        println!("{}", serde_json::to_string(&tools())?);
        return Ok(());
    }
    feno_plugin_sdk::init_tracing();
    feno_plugin_sdk::serve_tools_events(Containers::from_env()?).await
}
