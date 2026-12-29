//! Pure-Rust Redis / Valkey driver for Docklet (RESP2/RESP3 + TLS 1.3 via `rustls`).

pub mod command;
pub mod resp;
pub mod tls;

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use docklet_driver_api::statement::StatementKind;
use docklet_driver_api::{
    ColumnInfo, ConnectionConfig, ConnectionId, ConnectionSummary, DatabaseDriver, DatabaseError,
    DatabaseKind, ObjectKind, QueryColumn, QueryId, QueryRequest, QueryResult, QueryRow,
    SchemaInfo, Secret, SslMode, TableDescription, TableInfo, Value,
};
use tokio::net::TcpStream;
use tokio::runtime::{Builder, Runtime};
use tokio::sync::{Mutex as AsyncMutex, Notify, oneshot};

use command::{classify_command, split_commands};
use resp::{RedisStream, RespConn, RespValue};
use tls::connect_tls;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const PREFER_TLS_TIMEOUT: Duration = Duration::from_secs(4);
const COMMAND_TIMEOUT: Duration = Duration::from_secs(30);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

#[derive(Clone)]
struct RedisParams {
    host: String,
    port: u16,
    database: u16,
    user: Option<String>,
    ssl_mode: SslMode,
    password: Option<Secret>,
}

struct SessionState {
    conn: Option<RespConn>,
    current_db: u16,
    cluster_mode: bool,
}

struct Session {
    params: RedisParams,
    server_version: Option<String>,
    state: AsyncMutex<SessionState>,
}

fn attach_server_context(err: DatabaseError, server: Option<&str>, op: Option<&str>) -> DatabaseError {
    let mut parts: Vec<String> = Vec::new();
    if let Some(srv) = server.map(str::trim).filter(|s| !s.is_empty()) {
        parts.push(format!("server: {srv}"));
    }
    if let Some(op_name) = op.map(str::trim).filter(|s| !s.is_empty()) {
        parts.push(format!("op: {op_name}"));
    }
    if parts.is_empty() {
        return err;
    }
    let suffix = format!("\n[{}]", parts.join(" | "));
    match err {
        DatabaseError::Query { mut message, sql_state } => {
            if !message.contains("\n[server:") {
                message.push_str(&suffix);
            }
            DatabaseError::Query { message, sql_state }
        }
        DatabaseError::ConnectionFailed { mut message } => {
            if !message.contains("\n[server:") {
                message.push_str(&suffix);
            }
            DatabaseError::ConnectionFailed { message }
        }
        other => other,
    }
}

pub struct RedisDriver {
    rt: Option<Runtime>,
    next_id: AtomicU64,
    sessions: Mutex<HashMap<ConnectionId, Arc<Session>>>,
    inflight: Mutex<HashMap<QueryId, Arc<Notify>>>,
}

impl Drop for RedisDriver {
    fn drop(&mut self) {
        if let Some(rt) = self.rt.take() {
            rt.shutdown_background();
        }
    }
}

impl Default for RedisDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl RedisDriver {
    pub fn new() -> Self {
        let rt = Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("create tokio runtime for docklet-ext-redis");
        Self {
            rt: Some(rt),
            next_id: AtomicU64::new(1),
            sessions: Mutex::new(HashMap::new()),
            inflight: Mutex::new(HashMap::new()),
        }
    }

    async fn run_on_rt<T, F>(&self, fut: F) -> Result<T, DatabaseError>
    where
        T: Send + 'static,
        F: Future<Output = Result<T, DatabaseError>> + Send + 'static,
    {
        let (tx, rx) = oneshot::channel();
        let rt = self.rt.as_ref().ok_or_else(|| DatabaseError::Internal {
            message: "Redis 驱动运行时已关闭".into(),
        })?;
        rt.spawn(async move {
            let _ = tx.send(fut.await);
        });
        rx.await.map_err(|_| DatabaseError::Internal {
            message: "Redis 驱动后台任务意外中断".into(),
        })?
    }

    fn session(&self, id: &ConnectionId) -> Result<Arc<Session>, DatabaseError> {
        lock(&self.sessions)
            .get(id)
            .cloned()
            .ok_or_else(|| DatabaseError::UnknownConnection { connection: id.clone() })
    }
}

fn parse_params(config: ConnectionConfig, secret: Option<Secret>) -> Result<RedisParams, DatabaseError> {
    match config {
        ConnectionConfig::Redis { host, port, database, user, ssl_mode } => {
            let host = host.trim().to_owned();
            if host.is_empty() {
                return Err(DatabaseError::InvalidConfig { message: "Redis 主机地址不能为空".into() });
            }
            if port == 0 {
                return Err(DatabaseError::InvalidConfig { message: "Redis 端口必须大于 0".into() });
            }
            let user = user.map(|u| u.trim().to_owned()).filter(|u| !u.is_empty());
            let password = secret.filter(|s| !s.expose().is_empty());
            Ok(RedisParams {
                host,
                port,
                database,
                user,
                ssl_mode: ssl_mode.unwrap_or(SslMode::Disable),
                password,
            })
        }
        other => Err(DatabaseError::InvalidConfig {
            message: format!("Redis 驱动无法处理 {:?} 连接配置", other.kind()),
        }),
    }
}

fn is_auth_redis_error(msg: &str) -> bool {
    let up = msg.to_ascii_uppercase();
    up.starts_with("NOAUTH")
        || up.starts_with("WRONGPASS")
        || up.contains("INVALID PASSWORD")
        || up.contains("INVALID USERNAME-PASSWORD")
        || up.contains("AUTHENTICATION REQUIRED")
}

fn is_transient_io(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
    )
}

fn format_addr(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

async fn dial_stream(params: &RedisParams) -> Result<RespConn, DatabaseError> {
    let addr = format_addr(&params.host, params.port);
    match params.ssl_mode {
        SslMode::Disable => {
            let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&addr))
                .await
                .map_err(|_| DatabaseError::ConnectionFailed {
                    message: format!("连接 Redis ({addr}) 超时（{} 秒）", CONNECT_TIMEOUT.as_secs()),
                })?
                .map_err(|e| DatabaseError::ConnectionFailed {
                    message: format!("无法连接到 Redis ({addr})：{e}"),
                })?;
            let _ = tcp.set_nodelay(true);
            Ok(RespConn::new(RedisStream::Plain(tcp)))
        }
        SslMode::Require => {
            let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&addr))
                .await
                .map_err(|_| DatabaseError::ConnectionFailed {
                    message: format!("连接 Redis ({addr}) 超时（{} 秒）", CONNECT_TIMEOUT.as_secs()),
                })?
                .map_err(|e| DatabaseError::ConnectionFailed {
                    message: format!("无法连接到 Redis ({addr})：{e}"),
                })?;
            let _ = tcp.set_nodelay(true);
            let tls = tokio::time::timeout(CONNECT_TIMEOUT, connect_tls(tcp, &params.host))
                .await
                .map_err(|_| DatabaseError::ConnectionFailed {
                    message: format!("Redis ({addr}) TLS 握手超时"),
                })??;
            Ok(RespConn::new(RedisStream::Tls(Box::new(tls))))
        }
        SslMode::Prefer => {
            let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&addr))
                .await
                .map_err(|_| DatabaseError::ConnectionFailed {
                    message: format!("连接 Redis ({addr}) 超时（{} 秒）", CONNECT_TIMEOUT.as_secs()),
                })?
                .map_err(|e| DatabaseError::ConnectionFailed {
                    message: format!("无法连接到 Redis ({addr})：{e}"),
                })?;
            let _ = tcp.set_nodelay(true);
            if let Ok(Ok(tls)) = tokio::time::timeout(PREFER_TLS_TIMEOUT, connect_tls(tcp, &params.host)).await {
                return Ok(RespConn::new(RedisStream::Tls(Box::new(tls))));
            }
            let plain = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&addr))
                .await
                .map_err(|_| DatabaseError::ConnectionFailed {
                    message: format!("连接 Redis ({addr}) 超时"),
                })?
                .map_err(|e| DatabaseError::ConnectionFailed {
                    message: format!("无法连接到 Redis ({addr})：{e}"),
                })?;
            let _ = plain.set_nodelay(true);
            Ok(RespConn::new(RedisStream::Plain(plain)))
        }
    }
}

async fn establish(params: &RedisParams, db: u16) -> Result<(RespConn, Option<String>, bool), DatabaseError> {
    let mut conn = dial_stream(params).await?;

    // Authenticate when a password was supplied.
    if let Some(secret) = &params.password {
        let auth_reply = if let Some(user) = &params.user {
            let reply = exec_raw(&mut conn, &[b"AUTH".to_vec(), user.as_bytes().to_vec(), secret.expose().as_bytes().to_vec()]).await?;
            match reply {
                RespValue::Error(ref msg)
                    if user.eq_ignore_ascii_case("default")
                        && msg.to_ascii_lowercase().contains("wrong number of arguments") =>
                {
                    exec_raw(&mut conn, &[b"AUTH".to_vec(), secret.expose().as_bytes().to_vec()]).await?
                }
                other => other,
            }
        } else {
            exec_raw(&mut conn, &[b"AUTH".to_vec(), secret.expose().as_bytes().to_vec()]).await?
        };
        if let RespValue::Error(msg) = auth_reply {
            if is_auth_redis_error(&msg) {
                return Err(DatabaseError::AuthenticationFailed);
            }
            // Redis with no requirepass rejects AUTH with "ERR Client sent AUTH, but no password is set".
            if !msg.to_ascii_lowercase().contains("no password is set") {
                return Err(DatabaseError::ConnectionFailed { message: msg });
            }
        }
    }

    // Select requested database; tolerate cluster mode when database == 0.
    let mut cluster_mode = false;
    let select_reply = exec_raw(&mut conn, &[b"SELECT".to_vec(), db.to_string().into_bytes()]).await?;
    if let RespValue::Error(msg) = select_reply {
        if is_auth_redis_error(&msg) {
            return Err(DatabaseError::AuthenticationFailed);
        }
        let lower = msg.to_ascii_lowercase();
        if lower.contains("cluster") && db == 0 {
            cluster_mode = true;
        } else {
            return Err(DatabaseError::ConnectionFailed { message: msg });
        }
    }

    // Read server version via INFO server (fallback to PING when INFO is ACL-restricted).
    let mut version = match exec_raw(&mut conn, &[b"INFO".to_vec(), b"server".to_vec()]).await? {
        RespValue::BulkString(bytes) => parse_server_version(&String::from_utf8_lossy(&bytes)),
        RespValue::SimpleString(s) => parse_server_version(&s),
        RespValue::Error(msg) if is_auth_redis_error(&msg) => return Err(DatabaseError::AuthenticationFailed),
        _ => {
            match exec_raw(&mut conn, &[b"PING".to_vec()]).await? {
                RespValue::Error(msg) if is_auth_redis_error(&msg) => return Err(DatabaseError::AuthenticationFailed),
                RespValue::Error(msg) => return Err(DatabaseError::ConnectionFailed { message: msg }),
                _ => Some("Redis".into()),
            }
        }
    };
    if cluster_mode
        && let Some(ref mut v) = version
        && !v.contains("Cluster")
    {
        v.push_str(" (Cluster)");
    }

    Ok((conn, version, cluster_mode))
}

async fn exec_raw(conn: &mut RespConn, args: &[Vec<u8>]) -> Result<RespValue, DatabaseError> {
    tokio::time::timeout(COMMAND_TIMEOUT, conn.command(args))
        .await
        .map_err(|_| DatabaseError::Query {
            message: format!("Redis 命令执行超时（{} 秒）", COMMAND_TIMEOUT.as_secs()),
            sql_state: None,
        })?
        .map_err(|e| DatabaseError::ConnectionFailed { message: e.to_string() })
}

/// Extracts a concise server identity from Redis `INFO server` output, supporting Redis,
/// Valkey, Dragonfly, Garnet, KeyDB, Kvrocks, Tair, Upstash, and cluster mode indicators.
pub fn parse_server_version(info: &str) -> Option<String> {
    let mut redis_ver: Option<String> = None;
    let mut valkey_ver: Option<String> = None;
    let mut dragonfly_ver: Option<String> = None;
    let mut garnet_ver: Option<String> = None;
    let mut keydb_ver: Option<String> = None;
    let mut kvrocks_ver: Option<String> = None;
    let mut tair_ver: Option<String> = None;
    let mut server_name: Option<String> = None;
    let mut is_cluster = false;

    for line in info.lines() {
        let line = line.trim();
        let Some((key, raw_val)) = line.split_once(':') else {
            continue;
        };
        let val = raw_val.trim();
        if val.is_empty() {
            continue;
        }
        match key {
            "valkey_version" => valkey_ver = Some(format!("Valkey {val}")),
            "dragonfly_version" => dragonfly_ver = Some(format!("Dragonfly {val}")),
            "garnet_version" => garnet_ver = Some(format!("Garnet {val}")),
            "keydb_version" => keydb_ver = Some(format!("KeyDB {val}")),
            "kvrocks_version" => kvrocks_ver = Some(format!("Kvrocks {val}")),
            "tair_version" => tair_ver = Some(format!("Tair {val}")),
            "server_name" => server_name = Some(val.to_owned()),
            "redis_version" => redis_ver = Some(val.to_owned()),
            "redis_mode" if val.eq_ignore_ascii_case("cluster") => is_cluster = true,
            "cluster_enabled" if val == "1" => is_cluster = true,
            _ => {}
        }
    }

    let base = valkey_ver
        .or(dragonfly_ver)
        .or(garnet_ver)
        .or(keydb_ver)
        .or(kvrocks_ver)
        .or(tair_ver)
        .or_else(|| match (server_name.as_deref(), redis_ver.as_deref()) {
            (Some(name), Some(ver)) if !name.eq_ignore_ascii_case("redis") => {
                Some(format!("{name} (Redis {ver})"))
            }
            (_, Some(ver)) => Some(format!("Redis {ver}")),
            (Some(name), None) => Some(name.to_owned()),
            (None, None) => None,
        });

    base.map(|mut s| {
        if is_cluster && !s.contains("Cluster") {
            s.push_str(" (Cluster)");
        }
        s
    })
}

fn parse_db_name(schema: &str) -> Option<u16> {
    let trimmed = schema.trim();
    let digits = trimmed
        .strip_prefix("db")
        .or_else(|| trimmed.strip_prefix("DB"))
        .unwrap_or(trimmed);
    digits.parse::<u16>().ok()
}

fn bytes_to_value(bytes: Vec<u8>) -> Value {
    match String::from_utf8(bytes) {
        Ok(text) => Value::Text(text),
        Err(err) => Value::Bytes(err.into_bytes()),
    }
}

fn resp_scalar_to_value(v: RespValue) -> Value {
    match v {
        RespValue::Null => Value::Null,
        RespValue::Integer(n) => Value::Int(n),
        RespValue::Double(f) => Value::Float(f),
        RespValue::Boolean(b) => Value::Bool(b),
        RespValue::SimpleString(s) | RespValue::BigNumber(s) => Value::Text(s),
        RespValue::Error(e) => Value::Text(format!("(error) {e}")),
        RespValue::BulkString(b) => bytes_to_value(b),
        other => Value::Text(resp_to_json_value(other).to_string()),
    }
}

fn resp_to_json_value(v: RespValue) -> serde_json::Value {
    match v {
        RespValue::Null => serde_json::Value::Null,
        RespValue::Boolean(b) => serde_json::Value::Bool(b),
        RespValue::Integer(n) => serde_json::Value::Number(n.into()),
        RespValue::Double(f) => serde_json::Number::from_f64(f)
            .map(serde_json::Value::Number)
            .unwrap_or_else(|| serde_json::Value::String(f.to_string())),
        RespValue::SimpleString(s) | RespValue::BigNumber(s) => serde_json::Value::String(s),
        RespValue::Error(e) => serde_json::Value::String(format!("(error) {e}")),
        RespValue::BulkString(b) => serde_json::Value::String(String::from_utf8_lossy(&b).into_owned()),
        RespValue::Array(items) => serde_json::Value::Array(items.into_iter().map(resp_to_json_value).collect()),
        RespValue::Map(pairs) => {
            let mut map = serde_json::Map::new();
            for (k, v) in pairs {
                let key = k.as_lossy_string().unwrap_or_else(|| "(key)".into());
                map.insert(key, resp_to_json_value(v));
            }
            serde_json::Value::Object(map)
        }
    }
}

async fn ensure_connected<'a>(
    state: &'a mut SessionState,
    params: &RedisParams,
    target_db: u16,
) -> Result<&'a mut RespConn, DatabaseError> {
    if state.conn.is_none() {
        let (conn, _ver, cluster) = establish(params, target_db).await?;
        state.conn = Some(conn);
        state.current_db = target_db;
        state.cluster_mode = cluster;
    } else if state.current_db != target_db && !(state.cluster_mode && target_db == 0) {
        let conn = state.conn.as_mut().unwrap();
        match conn.command(&[b"SELECT".to_vec(), target_db.to_string().into_bytes()]).await {
            Ok(RespValue::Error(msg)) => {
                if msg.to_ascii_lowercase().contains("cluster") && target_db == 0 {
                    state.cluster_mode = true;
                } else {
                    return Err(DatabaseError::Query { message: msg, sql_state: None });
                }
            }
            Ok(_) => {
                state.current_db = target_db;
            }
            Err(io_err) if is_transient_io(&io_err) => {
                state.conn = None;
                let (conn, _ver, cluster) = establish(params, target_db).await?;
                state.conn = Some(conn);
                state.current_db = target_db;
                state.cluster_mode = cluster;
            }
            Err(io_err) => {
                state.conn = None;
                return Err(DatabaseError::ConnectionFailed { message: io_err.to_string() });
            }
        }
    }
    Ok(state.conn.as_mut().unwrap())
}

async fn run_cmd_with_retry(
    state: &mut SessionState,
    params: &RedisParams,
    target_db: u16,
    args: &[Vec<u8>],
    can_retry: bool,
) -> Result<RespValue, DatabaseError> {
    for attempt in 0..=usize::from(can_retry) {
        let conn = ensure_connected(state, params, target_db).await?;
        match tokio::time::timeout(COMMAND_TIMEOUT, conn.command(args)).await {
            Ok(Ok(val)) => return Ok(val),
            Ok(Err(io_err)) if attempt == 0 && can_retry && is_transient_io(&io_err) => {
                state.conn = None;
                continue;
            }
            Ok(Err(io_err)) => {
                state.conn = None;
                return Err(DatabaseError::ConnectionFailed { message: io_err.to_string() });
            }
            Err(_) => {
                state.conn = None;
                return Err(DatabaseError::Query {
                    message: format!("Redis 命令执行超时（{} 秒）", COMMAND_TIMEOUT.as_secs()),
                    sql_state: None,
                });
            }
        }
    }
    unreachable!()
}

async fn run_pipeline_with_retry(
    state: &mut SessionState,
    params: &RedisParams,
    target_db: u16,
    commands: &[Vec<Vec<u8>>],
    can_retry: bool,
) -> Result<Vec<RespValue>, DatabaseError> {
    for attempt in 0..=usize::from(can_retry) {
        let conn = ensure_connected(state, params, target_db).await?;
        match tokio::time::timeout(COMMAND_TIMEOUT, conn.pipeline(commands)).await {
            Ok(Ok(vals)) => return Ok(vals),
            Ok(Err(io_err)) if attempt == 0 && can_retry && is_transient_io(&io_err) => {
                state.conn = None;
                continue;
            }
            Ok(Err(io_err)) => {
                state.conn = None;
                return Err(DatabaseError::ConnectionFailed { message: io_err.to_string() });
            }
            Err(_) => {
                state.conn = None;
                return Err(DatabaseError::Query {
                    message: format!("Redis 批量命令执行超时（{} 秒）", COMMAND_TIMEOUT.as_secs()),
                    sql_state: None,
                });
            }
        }
    }
    unreachable!()
}

fn col(name: &str, data_type: &str) -> QueryColumn {
    QueryColumn { name: name.into(), data_type: data_type.into() }
}

fn parse_keyspace_info(text: &str) -> HashMap<u16, (i64, i64, i64)> {
    let mut stats = HashMap::new();
    for line in text.lines() {
        let line = line.trim();
        let Some((db_part, rest)) = line.split_once(':') else { continue };
        let Some(db_num) = db_part.strip_prefix("db").and_then(|s| s.parse::<u16>().ok()) else { continue };
        let (mut keys, mut expires, mut avg_ttl) = (0i64, 0i64, 0i64);
        for kv in rest.split(',') {
            if let Some((k, v)) = kv.split_once('=') {
                let n = v.trim().parse::<i64>().unwrap_or(0);
                match k.trim() {
                    "keys" => keys = n,
                    "expires" => expires = n,
                    "avg_ttl" => avg_ttl = n,
                    _ => {}
                }
            }
        }
        stats.insert(db_num, (keys, expires, avg_ttl));
    }
    stats
}

async fn handle_keyspace(
    state: &mut SessionState,
    params: &RedisParams,
    query_id: QueryId,
    started: Instant,
) -> Result<QueryResult, DatabaseError> {
    let db = state.current_db;
    let replies = run_pipeline_with_retry(
        state,
        params,
        db,
        &[
            vec![b"CONFIG".to_vec(), b"GET".to_vec(), b"databases".to_vec()],
            vec![b"INFO".to_vec(), b"keyspace".to_vec()],
        ],
        true,
    )
    .await?;

    let mut db_count: u16 = if state.cluster_mode { 1 } else { 16 };
    if let Some(cfg_reply) = replies.first() {
        match cfg_reply {
            RespValue::Array(items) if items.len() >= 2 => {
                if let Some(n) = items[1].as_i64() {
                    db_count = (n.clamp(1, 64)) as u16;
                }
            }
            RespValue::Map(pairs) => {
                if let Some((_, v)) = pairs.first()
                    && let Some(n) = v.as_i64()
                {
                    db_count = (n.clamp(1, 64)) as u16;
                }
            }
            _ => {}
        }
    }

    let info_text = replies.get(1).and_then(RespValue::as_lossy_string).unwrap_or_default();
    let stats = parse_keyspace_info(&info_text);
    if let Some(&max_db) = stats.keys().max() {
        db_count = db_count.max(max_db.saturating_add(1)).min(64);
    }

    let mut rows = Vec::with_capacity(db_count as usize);
    for d in 0..db_count {
        let (keys, expires, avg_ttl) = stats.get(&d).copied().unwrap_or((0, 0, 0));
        rows.push(QueryRow(vec![
            Value::Int(i64::from(d)),
            Value::Text(format!("db{d}")),
            Value::Int(keys),
            Value::Int(expires),
            Value::Int(avg_ttl),
        ]));
    }

    Ok(QueryResult {
        query_id,
        columns: vec![
            col("db", "INT"),
            col("name", "TEXT"),
            col("keys", "INT"),
            col("expires", "INT"),
            col("avg_ttl", "INT"),
        ],
        rows,
        rows_affected: None,
        truncated: false,
        elapsed_ms: started.elapsed().as_millis() as u64,
        in_transaction: false,
    })
}

async fn handle_scan(
    state: &mut SessionState,
    params: &RedisParams,
    args: &[Vec<u8>],
    query_id: QueryId,
    started: Instant,
) -> Result<QueryResult, DatabaseError> {
    let db = args
        .get(1)
        .and_then(|b| std::str::from_utf8(b).ok())
        .and_then(parse_db_name)
        .unwrap_or(state.current_db);
    let mut cursor = args
        .get(2)
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .unwrap_or_else(|| "0".into());
    let pattern = args
        .get(3)
        .cloned()
        .filter(|b| !b.is_empty())
        .unwrap_or_else(|| b"*".to_vec());
    let want: usize = args
        .get(4)
        .and_then(|b| std::str::from_utf8(b).ok())
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(100)
        .clamp(1, 1000);

    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    let mut keys: Vec<Vec<u8>> = Vec::new();
    let max_hops = if pattern == b"*" { 2 } else { 8 };

    for _ in 0..max_hops {
        let scan_cmd = vec![
            b"SCAN".to_vec(),
            cursor.as_bytes().to_vec(),
            b"MATCH".to_vec(),
            pattern.clone(),
            b"COUNT".to_vec(),
            want.max(100).to_string().into_bytes(),
        ];
        let reply = run_cmd_with_retry(state, params, db, &scan_cmd, true).await?;
        match reply {
            RespValue::Error(msg) => return Err(DatabaseError::Query { message: msg, sql_state: None }),
            RespValue::Array(mut parts) if parts.len() >= 2 => {
                cursor = parts[0].as_lossy_string().unwrap_or_else(|| "0".into());
                if let RespValue::Array(batch) = parts.remove(1) {
                    for item in batch {
                        if let Some(raw) = item.into_bytes()
                            && seen.insert(raw.clone())
                        {
                            keys.push(raw);
                        }
                    }
                }
            }
            _ => {
                cursor = "0".into();
                break;
            }
        }
        if cursor == "0" || keys.len() >= want {
            break;
        }
    }

    // Pipeline TYPE + PTTL for all discovered keys in a single round-trip.
    let mut rows: Vec<QueryRow> = Vec::with_capacity(keys.len().max(1));
    if !keys.is_empty() {
        let mut meta_cmds = Vec::with_capacity(keys.len() * 2);
        for key in &keys {
            meta_cmds.push(vec![b"TYPE".to_vec(), key.clone()]);
            meta_cmds.push(vec![b"PTTL".to_vec(), key.clone()]);
        }
        let meta = run_pipeline_with_retry(state, params, db, &meta_cmds, true).await?;
        for (idx, key) in keys.into_iter().enumerate() {
            let key_type = meta
                .get(idx * 2)
                .and_then(RespValue::as_lossy_string)
                .unwrap_or_else(|| "unknown".into());
            let pttl = meta
                .get(idx * 2 + 1)
                .and_then(RespValue::as_i64)
                .unwrap_or(-1);
            rows.push(QueryRow(vec![
                Value::Text(cursor.clone()),
                bytes_to_value(key),
                Value::Text(key_type),
                Value::Int(pttl),
            ]));
        }
    } else if cursor != "0" {
        // Carry next cursor back so UI can continue scanning sparse keyspaces.
        rows.push(QueryRow(vec![Value::Text(cursor), Value::Null, Value::Null, Value::Null]));
    }

    Ok(QueryResult {
        query_id,
        columns: vec![
            col("cursor", "TEXT"),
            col("key", "TEXT"),
            col("key_type", "TEXT"),
            col("pttl", "INT"),
        ],
        rows,
        rows_affected: None,
        truncated: false,
        elapsed_ms: started.elapsed().as_millis() as u64,
        in_transaction: false,
    })
}

async fn handle_inspect(
    state: &mut SessionState,
    params: &RedisParams,
    args: &[Vec<u8>],
    query_id: QueryId,
    started: Instant,
) -> Result<QueryResult, DatabaseError> {
    let db = args
        .get(1)
        .and_then(|b| std::str::from_utf8(b).ok())
        .and_then(parse_db_name)
        .unwrap_or(state.current_db);
    let Some(key) = args.get(2).cloned() else {
        return Err(DatabaseError::Query { message: "@INSPECT 缺少键名参数".into(), sql_state: None });
    };
    let limit: usize = args
        .get(3)
        .and_then(|b| std::str::from_utf8(b).ok())
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(500)
        .clamp(1, 5000);

    let meta = run_pipeline_with_retry(
        state,
        params,
        db,
        &[
            vec![b"TYPE".to_vec(), key.clone()],
            vec![b"PTTL".to_vec(), key.clone()],
            vec![b"MEMORY".to_vec(), b"USAGE".to_vec(), key.clone()],
        ],
        true,
    )
    .await?;

    let key_type = match meta.first() {
        Some(RespValue::Error(msg)) => return Err(DatabaseError::Query { message: msg.clone(), sql_state: None }),
        other => other.and_then(RespValue::as_lossy_string).unwrap_or_else(|| "none".into()),
    };
    let pttl = meta.get(1).and_then(RespValue::as_i64).unwrap_or(-2);
    let mem_val = match meta.get(2) {
        Some(RespValue::Integer(n)) => Value::Int(*n),
        _ => Value::Null,
    };

    let columns = vec![
        col("key_type", "TEXT"),
        col("pttl", "INT"),
        col("memory_bytes", "INT"),
        col("length", "INT"),
        col("field", "TEXT"),
        col("value", "TEXT"),
        col("score", "TEXT"),
    ];

    if key_type == "none" {
        return Ok(QueryResult {
            query_id,
            columns,
            rows: Vec::new(),
            rows_affected: None,
            truncated: false,
            elapsed_ms: started.elapsed().as_millis() as u64,
            in_transaction: false,
        });
    }

    let mut rows: Vec<QueryRow> = Vec::new();
    let mut truncated = false;

    match key_type.as_str() {
        "string" => {
            let res = run_pipeline_with_retry(
                state,
                params,
                db,
                &[vec![b"STRLEN".to_vec(), key.clone()], vec![b"GET".to_vec(), key.clone()]],
                true,
            )
            .await?;
            let len = res.first().and_then(RespValue::as_i64).unwrap_or(0);
            let val = res.into_iter().nth(1).map(resp_scalar_to_value).unwrap_or(Value::Null);
            rows.push(QueryRow(vec![
                Value::Text("string".into()),
                Value::Int(pttl),
                mem_val,
                Value::Int(len),
                Value::Null,
                val,
                Value::Null,
            ]));
        }
        "hash" => {
            let hlen = run_cmd_with_retry(state, params, db, &[b"HLEN".to_vec(), key.clone()], true)
                .await?
                .as_i64()
                .unwrap_or(0);
            let mut cursor = "0".to_string();
            let mut pairs: Vec<(Value, Value)> = Vec::new();
            for _ in 0..8 {
                let r = run_cmd_with_retry(
                    state,
                    params,
                    db,
                    &[
                        b"HSCAN".to_vec(),
                        key.clone(),
                        cursor.as_bytes().to_vec(),
                        b"COUNT".to_vec(),
                        limit.min(500).to_string().into_bytes(),
                    ],
                    true,
                )
                .await?;
                if let RespValue::Array(mut parts) = r
                    && parts.len() >= 2
                {
                    cursor = parts[0].as_lossy_string().unwrap_or_else(|| "0".into());
                    if let RespValue::Array(items) = parts.remove(1) {
                        let mut it = items.into_iter();
                        while let (Some(f), Some(v)) = (it.next(), it.next()) {
                            pairs.push((resp_scalar_to_value(f), resp_scalar_to_value(v)));
                            if pairs.len() >= limit {
                                break;
                            }
                        }
                    }
                } else {
                    break;
                }
                if cursor == "0" || pairs.len() >= limit {
                    break;
                }
            }
            truncated = (pairs.len() as i64) < hlen;
            if pairs.is_empty() {
                rows.push(QueryRow(vec![Value::Text("hash".into()), Value::Int(pttl), mem_val, Value::Int(hlen), Value::Null, Value::Null, Value::Null]));
            } else {
                for (f, v) in pairs {
                    rows.push(QueryRow(vec![Value::Text("hash".into()), Value::Int(pttl), mem_val.clone(), Value::Int(hlen), f, v, Value::Null]));
                }
            }
        }
        "list" => {
            let stop = (limit.saturating_sub(1)).to_string().into_bytes();
            let res = run_pipeline_with_retry(
                state,
                params,
                db,
                &[
                    vec![b"LLEN".to_vec(), key.clone()],
                    vec![b"LRANGE".to_vec(), key.clone(), b"0".to_vec(), stop],
                ],
                true,
            )
            .await?;
            let llen = res.first().and_then(RespValue::as_i64).unwrap_or(0);
            let items = match res.into_iter().nth(1) {
                Some(RespValue::Array(v)) => v,
                _ => Vec::new(),
            };
            truncated = (items.len() as i64) < llen;
            if items.is_empty() {
                rows.push(QueryRow(vec![Value::Text("list".into()), Value::Int(pttl), mem_val, Value::Int(llen), Value::Null, Value::Null, Value::Null]));
            } else {
                for (idx, item) in items.into_iter().enumerate() {
                    rows.push(QueryRow(vec![
                        Value::Text("list".into()),
                        Value::Int(pttl),
                        mem_val.clone(),
                        Value::Int(llen),
                        Value::Text(idx.to_string()),
                        resp_scalar_to_value(item),
                        Value::Null,
                    ]));
                }
            }
        }
        "set" => {
            let scard = run_cmd_with_retry(state, params, db, &[b"SCARD".to_vec(), key.clone()], true)
                .await?
                .as_i64()
                .unwrap_or(0);
            let mut cursor = "0".to_string();
            let mut members: Vec<Value> = Vec::new();
            for _ in 0..8 {
                let r = run_cmd_with_retry(
                    state,
                    params,
                    db,
                    &[
                        b"SSCAN".to_vec(),
                        key.clone(),
                        cursor.as_bytes().to_vec(),
                        b"COUNT".to_vec(),
                        limit.min(500).to_string().into_bytes(),
                    ],
                    true,
                )
                .await?;
                if let RespValue::Array(mut parts) = r
                    && parts.len() >= 2
                {
                    cursor = parts[0].as_lossy_string().unwrap_or_else(|| "0".into());
                    if let RespValue::Array(items) = parts.remove(1) {
                        for m in items {
                            members.push(resp_scalar_to_value(m));
                            if members.len() >= limit {
                                break;
                            }
                        }
                    }
                } else {
                    break;
                }
                if cursor == "0" || members.len() >= limit {
                    break;
                }
            }
            truncated = (members.len() as i64) < scard;
            if members.is_empty() {
                rows.push(QueryRow(vec![Value::Text("set".into()), Value::Int(pttl), mem_val, Value::Int(scard), Value::Null, Value::Null, Value::Null]));
            } else {
                for m in members {
                    rows.push(QueryRow(vec![Value::Text("set".into()), Value::Int(pttl), mem_val.clone(), Value::Int(scard), Value::Null, m, Value::Null]));
                }
            }
        }
        "zset" => {
            let stop = (limit.saturating_sub(1)).to_string().into_bytes();
            let res = run_pipeline_with_retry(
                state,
                params,
                db,
                &[
                    vec![b"ZCARD".to_vec(), key.clone()],
                    vec![b"ZRANGE".to_vec(), key.clone(), b"0".to_vec(), stop, b"WITHSCORES".to_vec()],
                ],
                true,
            )
            .await?;
            let zcard = res.first().and_then(RespValue::as_i64).unwrap_or(0);
            let items = match res.into_iter().nth(1) {
                Some(RespValue::Array(v)) => v,
                _ => Vec::new(),
            };
            let mut it = items.into_iter();
            let mut count = 0i64;
            while let (Some(member), Some(score)) = (it.next(), it.next()) {
                count += 1;
                rows.push(QueryRow(vec![
                    Value::Text("zset".into()),
                    Value::Int(pttl),
                    mem_val.clone(),
                    Value::Int(zcard),
                    Value::Null,
                    resp_scalar_to_value(member),
                    Value::Text(score.as_lossy_string().unwrap_or_default()),
                ]));
            }
            truncated = count < zcard;
            if rows.is_empty() {
                rows.push(QueryRow(vec![Value::Text("zset".into()), Value::Int(pttl), mem_val, Value::Int(zcard), Value::Null, Value::Null, Value::Null]));
            }
        }
        "stream" => {
            let res = run_pipeline_with_retry(
                state,
                params,
                db,
                &[
                    vec![b"XLEN".to_vec(), key.clone()],
                    vec![b"XREVRANGE".to_vec(), key.clone(), b"+".to_vec(), b"-".to_vec(), b"COUNT".to_vec(), limit.to_string().into_bytes()],
                ],
                true,
            )
            .await?;
            let xlen = res.first().and_then(RespValue::as_i64).unwrap_or(0);
            let entries = match res.into_iter().nth(1) {
                Some(RespValue::Array(v)) => v,
                _ => Vec::new(),
            };
            truncated = (entries.len() as i64) < xlen;
            for entry in entries {
                if let RespValue::Array(mut parts) = entry
                    && parts.len() >= 2
                {
                    let id = parts[0].as_lossy_string().unwrap_or_default();
                    let payload = format_stream_fields(parts.remove(1));
                    rows.push(QueryRow(vec![
                        Value::Text("stream".into()),
                        Value::Int(pttl),
                        mem_val.clone(),
                        Value::Int(xlen),
                        Value::Text(id),
                        Value::Text(payload),
                        Value::Null,
                    ]));
                }
            }
            if rows.is_empty() {
                rows.push(QueryRow(vec![Value::Text("stream".into()), Value::Int(pttl), mem_val, Value::Int(xlen), Value::Null, Value::Null, Value::Null]));
            }
        }
        other => {
            // Try RedisJSON if available; otherwise return metadata row cleanly.
            let val = match run_cmd_with_retry(state, params, db, &[b"JSON.GET".to_vec(), key.clone(), b"$".to_vec()], true).await {
                Ok(RespValue::BulkString(b)) => bytes_to_value(b),
                _ => Value::Text(format!("(暂不支持可视化预览的类型: {other})")),
            };
            rows.push(QueryRow(vec![Value::Text(other.into()), Value::Int(pttl), mem_val, Value::Int(1), Value::Null, val, Value::Null]));
        }
    }

    Ok(QueryResult {
        query_id,
        columns,
        rows,
        rows_affected: None,
        truncated,
        elapsed_ms: started.elapsed().as_millis() as u64,
        in_transaction: false,
    })
}

fn format_stream_fields(val: RespValue) -> String {
    match val {
        RespValue::Array(items) => {
            let mut map = serde_json::Map::new();
            let mut it = items.into_iter();
            while let (Some(k), Some(v)) = (it.next(), it.next()) {
                let key = k.as_lossy_string().unwrap_or_default();
                map.insert(key, resp_to_json_value(v));
            }
            serde_json::Value::Object(map).to_string()
        }
        other => resp_to_json_value(other).to_string(),
    }
}

fn format_redis_response(
    cmd: &[Vec<u8>],
    reply: RespValue,
    query_id: QueryId,
    max_rows: u32,
    started: Instant,
) -> Result<QueryResult, DatabaseError> {
    if let RespValue::Error(msg) = reply {
        if is_auth_redis_error(&msg) {
            return Err(DatabaseError::AuthenticationFailed);
        }
        return Err(DatabaseError::Query { message: msg, sql_state: None });
    }

    let op = cmd.first().map(|a| String::from_utf8_lossy(a).to_ascii_uppercase()).unwrap_or_default();
    let has_withscores = cmd.iter().any(|a| String::from_utf8_lossy(a).eq_ignore_ascii_case("WITHSCORES"));
    let limit = if max_rows == 0 { usize::MAX } else { max_rows as usize };
    let mut truncated = false;

    let (columns, rows): (Vec<QueryColumn>, Vec<QueryRow>) = match (op.as_str(), reply) {
        ("INFO", RespValue::BulkString(bytes)) => {
            let text = String::from_utf8_lossy(&bytes);
            let mut section = String::from("general");
            let mut rows = Vec::new();
            for line in text.lines() {
                let line = line.trim();
                if line.is_empty() { continue; }
                if let Some(sec) = line.strip_prefix('#') {
                    section = sec.trim().to_owned();
                    continue;
                }
                if let Some((k, v)) = line.split_once(':') {
                    if rows.len() >= limit { truncated = true; break; }
                    rows.push(QueryRow(vec![Value::Text(section.clone()), Value::Text(k.trim().into()), Value::Text(v.trim().into())]));
                }
            }
            (vec![col("section", "TEXT"), col("key", "TEXT"), col("value", "TEXT")], rows)
        }
        ("HGETALL" | "CONFIG", RespValue::Array(items)) if items.len() % 2 == 0 => {
            let mut rows = Vec::new();
            let mut it = items.into_iter();
            while let (Some(k), Some(v)) = (it.next(), it.next()) {
                if rows.len() >= limit { truncated = true; break; }
                rows.push(QueryRow(vec![resp_scalar_to_value(k), resp_scalar_to_value(v)]));
            }
            (vec![col("field", "TEXT"), col("value", "TEXT")], rows)
        }
        (_, RespValue::Map(pairs)) => {
            let mut rows = Vec::new();
            for (k, v) in pairs {
                if rows.len() >= limit { truncated = true; break; }
                rows.push(QueryRow(vec![resp_scalar_to_value(k), resp_scalar_to_value(v)]));
            }
            (vec![col("field", "TEXT"), col("value", "TEXT")], rows)
        }
        (_, RespValue::Array(items)) if has_withscores && items.len() % 2 == 0 => {
            let mut rows = Vec::new();
            let mut it = items.into_iter();
            while let (Some(m), Some(s)) = (it.next(), it.next()) {
                if rows.len() >= limit { truncated = true; break; }
                rows.push(QueryRow(vec![resp_scalar_to_value(m), resp_scalar_to_value(s)]));
            }
            (vec![col("member", "TEXT"), col("score", "TEXT")], rows)
        }
        ("SCAN" | "SSCAN", RespValue::Array(mut parts)) if parts.len() == 2 => {
            let cursor = parts[0].as_lossy_string().unwrap_or_else(|| "0".into());
            let mut rows = Vec::new();
            if let RespValue::Array(items) = parts.remove(1) {
                for item in items {
                    if rows.len() >= limit { truncated = true; break; }
                    rows.push(QueryRow(vec![Value::Text(cursor.clone()), resp_scalar_to_value(item)]));
                }
            }
            if rows.is_empty() {
                rows.push(QueryRow(vec![Value::Text(cursor), Value::Null]));
            }
            (vec![col("cursor", "TEXT"), col("value", "TEXT")], rows)
        }
        ("HSCAN" | "ZSCAN", RespValue::Array(mut parts)) if parts.len() == 2 => {
            let cursor = parts[0].as_lossy_string().unwrap_or_else(|| "0".into());
            let mut rows = Vec::new();
            if let RespValue::Array(items) = parts.remove(1) {
                let mut it = items.into_iter();
                while let (Some(k), Some(v)) = (it.next(), it.next()) {
                    if rows.len() >= limit { truncated = true; break; }
                    rows.push(QueryRow(vec![Value::Text(cursor.clone()), resp_scalar_to_value(k), resp_scalar_to_value(v)]));
                }
            }
            if rows.is_empty() {
                rows.push(QueryRow(vec![Value::Text(cursor), Value::Null, Value::Null]));
            }
            let second_col = if op == "ZSCAN" { "score" } else { "value" };
            (vec![col("cursor", "TEXT"), col("field", "TEXT"), col(second_col, "TEXT")], rows)
        }
        ("XRANGE" | "XREVRANGE", RespValue::Array(entries)) => {
            let mut rows = Vec::new();
            for entry in entries {
                if rows.len() >= limit { truncated = true; break; }
                match entry {
                    RespValue::Array(mut parts) if parts.len() >= 2 => {
                        let id = parts[0].as_lossy_string().unwrap_or_default();
                        let payload = format_stream_fields(parts.remove(1));
                        rows.push(QueryRow(vec![Value::Text(id), Value::Text(payload)]));
                    }
                    other => {
                        rows.push(QueryRow(vec![Value::Null, resp_scalar_to_value(other)]));
                    }
                }
            }
            (vec![col("id", "TEXT"), col("fields", "TEXT")], rows)
        }
        (_, RespValue::Array(items)) => {
            let mut rows = Vec::new();
            for (idx, item) in items.into_iter().enumerate() {
                if rows.len() >= limit { truncated = true; break; }
                rows.push(QueryRow(vec![Value::Int(idx as i64), resp_scalar_to_value(item)]));
            }
            (vec![col("index", "INT"), col("value", "TEXT")], rows)
        }
        (_, scalar) => {
            (vec![col("result", "TEXT")], vec![QueryRow(vec![resp_scalar_to_value(scalar)])])
        }
    };

    Ok(QueryResult {
        query_id,
        columns,
        rows,
        rows_affected: None,
        truncated,
        elapsed_ms: started.elapsed().as_millis() as u64,
        in_transaction: false,
    })
}

#[async_trait]
impl DatabaseDriver for RedisDriver {
    fn kind(&self) -> DatabaseKind {
        DatabaseKind::Redis
    }

    async fn connect(&self, config: ConnectionConfig, secret: Option<Secret>) -> Result<ConnectionSummary, DatabaseError> {
        let params = parse_params(config, secret)?;
        let initial_db = params.database;
        let p = params.clone();
        let (conn, server_version, cluster_mode) = self.run_on_rt(async move { establish(&p, initial_db).await }).await?;
        let id = ConnectionId(format!("redis-{}", self.next_id.fetch_add(1, Ordering::Relaxed)));
        let session = Arc::new(Session {
            params,
            server_version: server_version.clone(),
            state: AsyncMutex::new(SessionState {
                conn: Some(conn),
                current_db: initial_db,
                cluster_mode,
            }),
        });
        lock(&self.sessions).insert(id.clone(), session);
        Ok(ConnectionSummary { id, kind: DatabaseKind::Redis, server_version })
    }

    async fn test_connection(&self, config: ConnectionConfig, secret: Option<Secret>) -> Result<ConnectionSummary, DatabaseError> {
        let params = parse_params(config, secret)?;
        let initial_db = params.database;
        let (_conn, server_version, _cluster) = self.run_on_rt(async move { establish(&params, initial_db).await }).await?;
        Ok(ConnectionSummary {
            id: ConnectionId("test".into()),
            kind: DatabaseKind::Redis,
            server_version,
        })
    }

    async fn disconnect(&self, connection: &ConnectionId) -> Result<(), DatabaseError> {
        lock(&self.sessions).remove(connection);
        Ok(())
    }

    async fn list_schemas(&self, connection: &ConnectionId) -> Result<Vec<SchemaInfo>, DatabaseError> {
        let session = self.session(connection)?;
        self.run_on_rt(async move {
            let mut state = session.state.lock().await;
            let res = handle_keyspace(&mut state, &session.params, QueryId("schemas".into()), Instant::now())
                .await
                .map_err(|e| attach_server_context(e, session.server_version.as_deref(), Some("list_schemas")))?;
            let schemas = res
                .rows
                .into_iter()
                .filter_map(|row| match row.0.into_iter().nth(1) {
                    Some(Value::Text(name)) => Some(SchemaInfo { name }),
                    _ => None,
                })
                .collect();
            Ok(schemas)
        })
        .await
    }

    async fn list_tables(&self, connection: &ConnectionId, schema: &str) -> Result<Vec<TableInfo>, DatabaseError> {
        let session = self.session(connection)?;
        let db_name = schema.to_owned();
        let db = parse_db_name(&db_name).unwrap_or(0);
        self.run_on_rt(async move {
            let mut state = session.state.lock().await;
            let args = vec![
                b"@SCAN".to_vec(),
                db.to_string().into_bytes(),
                b"0".to_vec(),
                b"*".to_vec(),
                b"200".to_vec(),
            ];
            let res = handle_scan(&mut state, &session.params, &args, QueryId("tables".into()), Instant::now())
                .await
                .map_err(|e| attach_server_context(e, session.server_version.as_deref(), Some("list_tables")))?;
            let tables = res
                .rows
                .into_iter()
                .filter_map(|row| match row.0.into_iter().nth(1) {
                    Some(Value::Text(name)) => Some(TableInfo { schema: db_name.clone(), name, kind: ObjectKind::Table }),
                    _ => None,
                })
                .collect();
            Ok(tables)
        })
        .await
    }

    async fn list_views(&self, connection: &ConnectionId, _schema: &str) -> Result<Vec<TableInfo>, DatabaseError> {
        let _ = self.session(connection)?;
        Ok(Vec::new())
    }

    async fn describe_table(&self, connection: &ConnectionId, schema: &str, table: &str) -> Result<TableDescription, DatabaseError> {
        let _ = self.session(connection)?;
        Ok(TableDescription {
            table: TableInfo { schema: schema.into(), name: table.into(), kind: ObjectKind::Table },
            columns: vec![
                ColumnInfo { name: "key".into(), data_type: "TEXT".into(), nullable: false, primary_key: true, default_value: None, comment: None },
                ColumnInfo { name: "type".into(), data_type: "TEXT".into(), nullable: false, primary_key: false, default_value: None, comment: None },
                ColumnInfo { name: "ttl".into(), data_type: "INT".into(), nullable: true, primary_key: false, default_value: None, comment: None },
                ColumnInfo { name: "value".into(), data_type: "TEXT".into(), nullable: true, primary_key: false, default_value: None, comment: None },
            ],
        })
    }

    async fn execute_query(&self, connection: &ConnectionId, request: QueryRequest) -> Result<QueryResult, DatabaseError> {
        let session = self.session(connection)?;
        let commands = split_commands(&request.sql).map_err(|message| DatabaseError::Query { message, sql_state: None })?;
        if commands.is_empty() {
            return Ok(QueryResult {
                query_id: request.query_id,
                columns: Vec::new(),
                rows: Vec::new(),
                rows_affected: Some(0),
                truncated: false,
                elapsed_ms: 0,
                in_transaction: false,
            });
        }
        // Fail-safe mutation gate BEFORE sending a single byte over the wire.
        if !request.allow_mutation && commands.iter().any(|c| classify_command(c) == StatementKind::Mutation) {
            return Err(DatabaseError::MutationNotConfirmed);
        }

        let cancel = Arc::new(Notify::new());
        let qid = request.query_id.clone();
        lock(&self.inflight).insert(qid.clone(), cancel.clone());
        let max_rows = request.max_rows;

        let fut = self.run_on_rt(async move {
            let started = Instant::now();
            let mut state = tokio::select! {
                guard = session.state.lock() => guard,
                _ = cancel.notified() => return Err(DatabaseError::Cancelled { query: qid }),
            };

            let mut last_result: Option<QueryResult> = None;
            for raw_cmd in commands {
                let first_upper = raw_cmd
                    .first()
                    .map(|a| String::from_utf8_lossy(a).to_ascii_uppercase())
                    .unwrap_or_default();

                // Dispatch internal pipelined read helpers and `@DB <n>` scoped commands.
                let step = async {
                    match first_upper.as_str() {
                        "@KEYSPACE" => handle_keyspace(&mut state, &session.params, qid.clone(), started).await,
                        "@SCAN" => handle_scan(&mut state, &session.params, &raw_cmd, qid.clone(), started).await,
                        "@INSPECT" => handle_inspect(&mut state, &session.params, &raw_cmd, qid.clone(), started).await,
                        "@DB" => {
                            let target_db = raw_cmd
                                .get(1)
                                .and_then(|b| std::str::from_utf8(b).ok())
                                .and_then(parse_db_name)
                                .ok_or_else(|| DatabaseError::Query {
                                    message: "@DB 需要有效的数据库编号（如 @DB 0 GET key）".into(),
                                    sql_state: None,
                                })?;
                            let inner = &raw_cmd[2..];
                            if inner.is_empty() {
                                return Err(DatabaseError::Query { message: "@DB 后缺少 Redis 命令".into(), sql_state: None });
                            }
                            let is_read = classify_command(inner) == StatementKind::Read;
                            let reply = run_cmd_with_retry(&mut state, &session.params, target_db, inner, is_read).await?;
                            format_redis_response(inner, reply, qid.clone(), max_rows, started)
                        }
                        _ => {
                            let is_read = classify_command(&raw_cmd) == StatementKind::Read;
                            let cur_db = state.current_db;
                            let reply = run_cmd_with_retry(&mut state, &session.params, cur_db, &raw_cmd, is_read).await?;
                            if first_upper == "SELECT"
                                && !matches!(reply, RespValue::Error(_))
                                && let Some(next_db) = raw_cmd
                                    .get(1)
                                    .and_then(|b| std::str::from_utf8(b).ok())
                                    .and_then(parse_db_name)
                            {
                                state.current_db = next_db;
                            }
                            format_redis_response(&raw_cmd, reply, qid.clone(), max_rows, started)
                        }
                    }
                };

                let res = tokio::select! {
                    r = step => r.map_err(|e| attach_server_context(e, session.server_version.as_deref(), None))?,
                    _ = cancel.notified() => {
                        // Drop socket so an aborted response cannot desync the next command.
                        state.conn = None;
                        return Err(DatabaseError::Cancelled { query: qid });
                    }
                };
                last_result = Some(res);
            }

            Ok(last_result.unwrap_or(QueryResult {
                query_id: qid,
                columns: Vec::new(),
                rows: Vec::new(),
                rows_affected: Some(0),
                truncated: false,
                elapsed_ms: started.elapsed().as_millis() as u64,
                in_transaction: false,
            }))
        });

        let result = fut.await;
        lock(&self.inflight).remove(&request.query_id);
        result
    }

    async fn cancel_query(&self, _connection: &ConnectionId, query: &QueryId) -> Result<(), DatabaseError> {
        if let Some(notify) = lock(&self.inflight).get(query).cloned() {
            notify.notify_waiters();
        }
        Ok(())
    }
}
