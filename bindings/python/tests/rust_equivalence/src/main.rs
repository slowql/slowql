use slowql_lib::config::Config;
use slowql_lib::engine::Engine;

fn main() {
    let mut config = Config::default();
    config.analysis.dialect = Some("postgresql".to_string());
    let result = Engine::new(config).analyze("SELECT * FROM users", None, None);
    println!("{}", serde_json::to_string(&result).unwrap());
}
