use std::sync::Arc;

use docklet_driver_api::protocol;
use docklet_ext_redis::RedisDriver;

fn main() {
    let driver = Arc::new(RedisDriver::new());
    if let Err(err) = protocol::serve(driver, env!("CARGO_PKG_VERSION")) {
        eprintln!("docklet-driver-redis: {err}");
        std::process::exit(1);
    }
}
