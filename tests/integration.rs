use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use docklet_driver_api::{
    ConnectionConfig, DatabaseDriver, DatabaseError, DatabaseKind, QueryId, QueryRequest, Secret,
    SslMode, Value,
};
use docklet_ext_redis::RedisDriver;
use docklet_ext_redis::resp::{RespValue, read_value};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

#[derive(Clone)]
enum Entry {
    Str(Vec<u8>),
    Hash(BTreeMap<String, Vec<u8>>),
    List(Vec<Vec<u8>>),
    Set(Vec<Vec<u8>>),
    ZSet(Vec<(String, f64)>),
    Stream(Vec<(String, Vec<(String, String)>)>),
}

#[derive(Default)]
struct MockStore {
    require_user: Option<String>,
    require_pass: Option<String>,
    dbs: HashMap<u16, BTreeMap<String, (Entry, i64)>>,
}

fn encode_resp(val: &RespValue, out: &mut Vec<u8>) {
    use std::io::Write;
    match val {
        RespValue::SimpleString(s) => { let _ = write!(out, "+{s}\r\n"); }
        RespValue::Error(e) => { let _ = write!(out, "-{e}\r\n"); }
        RespValue::Integer(n) => { let _ = write!(out, ":{n}\r\n"); }
        RespValue::Null => out.extend_from_slice(b"$-1\r\n"),
        RespValue::BulkString(b) => {
            let _ = write!(out, "${}\r\n", b.len());
            out.extend_from_slice(b);
            out.extend_from_slice(b"\r\n");
        }
        RespValue::Array(items) => {
            let _ = write!(out, "*{}\r\n", items.len());
            for item in items {
                encode_resp(item, out);
            }
        }
        _ => out.extend_from_slice(b"$-1\r\n"),
    }
}

fn glob_match(pattern: &str, text: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    let (p, t) = (pattern.as_bytes(), text.as_bytes());
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_p = Some(pi);
            star_t = ti;
            pi += 1;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

async fn spawn_mock_redis(store: Arc<Mutex<MockStore>>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let store = store.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(stream);
                let mut authed = store.lock().unwrap().require_pass.is_none();
                let mut db: u16 = 0;
                while let Ok(val) = read_value(&mut reader, 0).await {
                    let args: Vec<Vec<u8>> = match val {
                        RespValue::Array(items) => items.into_iter().filter_map(RespValue::into_bytes).collect(),
                        _ => continue,
                    };
                    let op = args.first().map(|a| String::from_utf8_lossy(a).to_ascii_uppercase()).unwrap_or_default();
                    let arg_str = |idx: usize| args.get(idx).map(|b| String::from_utf8_lossy(b).into_owned()).unwrap_or_default();
                    let reply = if op == "AUTH" {
                        let st = store.lock().unwrap();
                        let ok = match (&st.require_user, &st.require_pass) {
                            (Some(u), Some(p)) => args.len() == 3 && arg_str(1) == *u && arg_str(2) == *p,
                            (None, Some(p)) => {
                                (args.len() == 2 && arg_str(1) == *p)
                                    || (args.len() == 3 && arg_str(1) == "default" && arg_str(2) == *p)
                            }
                            _ => true,
                        };
                        if ok {
                            authed = true;
                            RespValue::SimpleString("OK".into())
                        } else {
                            RespValue::Error("WRONGPASS invalid username-password pair".into())
                        }
                    } else if !authed {
                        RespValue::Error("NOAUTH Authentication required.".into())
                    } else {
                        let mut st = store.lock().unwrap();
                        match op.as_str() {
                            "PING" => RespValue::SimpleString("PONG".into()),
                            "SELECT" => {
                                db = arg_str(1).parse().unwrap_or(0);
                                RespValue::SimpleString("OK".into())
                            }
                            "CONFIG" if arg_str(1).eq_ignore_ascii_case("GET") && arg_str(2) == "databases" => {
                                RespValue::Array(vec![
                                    RespValue::BulkString(b"databases".to_vec()),
                                    RespValue::BulkString(b"4".to_vec()),
                                ])
                            }
                            "INFO" => {
                                let section = arg_str(1).to_ascii_lowercase();
                                if section == "keyspace" {
                                    let mut body = String::from("# Keyspace\r\n");
                                    for (&d, map) in &st.dbs {
                                        if !map.is_empty() {
                                            let exp = map.values().filter(|(_, ttl)| *ttl > 0).count();
                                            body.push_str(&format!("db{d}:keys={},expires={exp},avg_ttl=60000\r\n", map.len()));
                                        }
                                    }
                                    RespValue::BulkString(body.into_bytes())
                                } else {
                                    RespValue::BulkString(b"# Server\r\nredis_version:7.2.4\r\n".to_vec())
                                }
                            }
                            "SCAN" => {
                                let pattern = if arg_str(2).eq_ignore_ascii_case("MATCH") { arg_str(3) } else { "*".into() };
                                let keys: Vec<RespValue> = st
                                    .dbs
                                    .get(&db)
                                    .into_iter()
                                    .flat_map(|m| m.keys())
                                    .filter(|k| glob_match(&pattern, k))
                                    .map(|k| RespValue::BulkString(k.as_bytes().to_vec()))
                                    .collect();
                                RespValue::Array(vec![RespValue::BulkString(b"0".to_vec()), RespValue::Array(keys)])
                            }
                            "TYPE" => {
                                let k = arg_str(1);
                                let t = match st.dbs.get(&db).and_then(|m| m.get(&k)) {
                                    Some((Entry::Str(_), _)) => "string",
                                    Some((Entry::Hash(_), _)) => "hash",
                                    Some((Entry::List(_), _)) => "list",
                                    Some((Entry::Set(_), _)) => "set",
                                    Some((Entry::ZSet(_), _)) => "zset",
                                    Some((Entry::Stream(_), _)) => "stream",
                                    None => "none",
                                };
                                RespValue::SimpleString(t.into())
                            }
                            "PTTL" => {
                                let k = arg_str(1);
                                let ttl = st.dbs.get(&db).and_then(|m| m.get(&k)).map(|(_, t)| *t).unwrap_or(-2);
                                RespValue::Integer(ttl)
                            }
                            "MEMORY" => RespValue::Integer(128),
                            "STRLEN" => {
                                let k = arg_str(1);
                                let n = match st.dbs.get(&db).and_then(|m| m.get(&k)) {
                                    Some((Entry::Str(b), _)) => b.len() as i64,
                                    _ => 0,
                                };
                                RespValue::Integer(n)
                            }
                            "GET" => {
                                let k = arg_str(1);
                                match st.dbs.get(&db).and_then(|m| m.get(&k)) {
                                    Some((Entry::Str(b), _)) => RespValue::BulkString(b.clone()),
                                    _ => RespValue::Null,
                                }
                            }
                            "SET" => {
                                let k = arg_str(1);
                                let v = args.get(2).cloned().unwrap_or_default();
                                st.dbs.entry(db).or_default().insert(k, (Entry::Str(v), -1));
                                RespValue::SimpleString("OK".into())
                            }
                            "DEL" => {
                                let k = arg_str(1);
                                let removed = st.dbs.entry(db).or_default().remove(&k).is_some();
                                RespValue::Integer(i64::from(removed))
                            }
                            "EXPIRE" => {
                                let k = arg_str(1);
                                let secs: i64 = arg_str(2).parse().unwrap_or(0);
                                if let Some((_, ttl)) = st.dbs.entry(db).or_default().get_mut(&k) {
                                    *ttl = secs * 1000;
                                    RespValue::Integer(1)
                                } else {
                                    RespValue::Integer(0)
                                }
                            }
                            "HLEN" => {
                                let n = match st.dbs.get(&db).and_then(|m| m.get(&arg_str(1))) {
                                    Some((Entry::Hash(h), _)) => h.len() as i64,
                                    _ => 0,
                                };
                                RespValue::Integer(n)
                            }
                            "HSCAN" => {
                                let mut flat = Vec::new();
                                if let Some((Entry::Hash(h), _)) = st.dbs.get(&db).and_then(|m| m.get(&arg_str(1))) {
                                    for (f, v) in h {
                                        flat.push(RespValue::BulkString(f.as_bytes().to_vec()));
                                        flat.push(RespValue::BulkString(v.clone()));
                                    }
                                }
                                RespValue::Array(vec![RespValue::BulkString(b"0".to_vec()), RespValue::Array(flat)])
                            }
                            "HGETALL" => {
                                let mut flat = Vec::new();
                                if let Some((Entry::Hash(h), _)) = st.dbs.get(&db).and_then(|m| m.get(&arg_str(1))) {
                                    for (f, v) in h {
                                        flat.push(RespValue::BulkString(f.as_bytes().to_vec()));
                                        flat.push(RespValue::BulkString(v.clone()));
                                    }
                                }
                                RespValue::Array(flat)
                            }
                            "HSET" => {
                                let k = arg_str(1);
                                let f = arg_str(2);
                                let v = args.get(3).cloned().unwrap_or_default();
                                let entry = st.dbs.entry(db).or_default().entry(k).or_insert_with(|| (Entry::Hash(BTreeMap::new()), -1));
                                if let Entry::Hash(h) = &mut entry.0 {
                                    h.insert(f, v);
                                }
                                RespValue::Integer(1)
                            }
                            "LLEN" => {
                                let n = match st.dbs.get(&db).and_then(|m| m.get(&arg_str(1))) {
                                    Some((Entry::List(l), _)) => l.len() as i64,
                                    _ => 0,
                                };
                                RespValue::Integer(n)
                            }
                            "LRANGE" => {
                                let items = match st.dbs.get(&db).and_then(|m| m.get(&arg_str(1))) {
                                    Some((Entry::List(l), _)) => l.iter().map(|b| RespValue::BulkString(b.clone())).collect(),
                                    _ => Vec::new(),
                                };
                                RespValue::Array(items)
                            }
                            "SCARD" => {
                                let n = match st.dbs.get(&db).and_then(|m| m.get(&arg_str(1))) {
                                    Some((Entry::Set(s), _)) => s.len() as i64,
                                    _ => 0,
                                };
                                RespValue::Integer(n)
                            }
                            "SSCAN" => {
                                let items = match st.dbs.get(&db).and_then(|m| m.get(&arg_str(1))) {
                                    Some((Entry::Set(s), _)) => s.iter().map(|b| RespValue::BulkString(b.clone())).collect(),
                                    _ => Vec::new(),
                                };
                                RespValue::Array(vec![RespValue::BulkString(b"0".to_vec()), RespValue::Array(items)])
                            }
                            "ZCARD" => {
                                let n = match st.dbs.get(&db).and_then(|m| m.get(&arg_str(1))) {
                                    Some((Entry::ZSet(z), _)) => z.len() as i64,
                                    _ => 0,
                                };
                                RespValue::Integer(n)
                            }
                            "ZRANGE" => {
                                let mut items = Vec::new();
                                if let Some((Entry::ZSet(z), _)) = st.dbs.get(&db).and_then(|m| m.get(&arg_str(1))) {
                                    for (m, s) in z {
                                        items.push(RespValue::BulkString(m.as_bytes().to_vec()));
                                        items.push(RespValue::BulkString(s.to_string().into_bytes()));
                                    }
                                }
                                RespValue::Array(items)
                            }
                            "XLEN" => {
                                let n = match st.dbs.get(&db).and_then(|m| m.get(&arg_str(1))) {
                                    Some((Entry::Stream(s), _)) => s.len() as i64,
                                    _ => 0,
                                };
                                RespValue::Integer(n)
                            }
                            "XREVRANGE" => {
                                let mut items = Vec::new();
                                if let Some((Entry::Stream(s), _)) = st.dbs.get(&db).and_then(|m| m.get(&arg_str(1))) {
                                    for (id, fields) in s.iter().rev() {
                                        let mut kv = Vec::new();
                                        for (fk, fv) in fields {
                                            kv.push(RespValue::BulkString(fk.as_bytes().to_vec()));
                                            kv.push(RespValue::BulkString(fv.as_bytes().to_vec()));
                                        }
                                        items.push(RespValue::Array(vec![
                                            RespValue::BulkString(id.as_bytes().to_vec()),
                                            RespValue::Array(kv),
                                        ]));
                                    }
                                }
                                RespValue::Array(items)
                            }
                            other => RespValue::Error(format!("ERR unknown command '{other}'")),
                        }
                    };
                    let mut wire = Vec::new();
                    encode_resp(&reply, &mut wire);
                    if reader.get_mut().write_all(&wire).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    port
}

fn seeded_store() -> Arc<Mutex<MockStore>> {
    let mut store = MockStore {
        require_user: Some("ops".into()),
        require_pass: Some("s3cr3t".into()),
        dbs: HashMap::new(),
    };
    let db0 = store.dbs.entry(0).or_default();
    db0.insert("user:1".into(), (Entry::Str(br#"{"name":"Alice"}"#.to_vec()), 60_000));
    db0.insert("bin:raw".into(), (Entry::Str(vec![0x00, 0xff, 0xfe]), -1));
    db0.insert(
        "order:9".into(),
        (
            Entry::Hash(BTreeMap::from([
                ("status".into(), b"paid".to_vec()),
                ("total".into(), b"128.5".to_vec()),
            ])),
            -1,
        ),
    );
    db0.insert("queue:jobs".into(), (Entry::List(vec![b"job-a".to_vec(), b"job-b".to_vec()]), -1));
    db0.insert("tags:hot".into(), (Entry::Set(vec![b"rust".to_vec(), b"redis".to_vec()]), -1));
    db0.insert("rank:daily".into(), (Entry::ZSet(vec![("alice".into(), 99.5), ("bob".into(), 82.0)]), -1));
    db0.insert(
        "events:audit".into(),
        (Entry::Stream(vec![("1700000000000-0".into(), vec![("action".into(), "login".into())])]), -1),
    );
    store.dbs.entry(2).or_default().insert("cache:home".into(), (Entry::Str(b"ok".to_vec()), 30_000));
    Arc::new(Mutex::new(store))
}

#[tokio::test]
async fn end_to_end_auth_keyspace_scan_inspect_and_mutations() {
    let port = spawn_mock_redis(seeded_store()).await;
    let driver = RedisDriver::new();
    let cfg = ConnectionConfig::Redis {
        host: "127.0.0.1".into(),
        port,
        database: 0,
        user: Some("ops".into()),
        ssl_mode: Some(SslMode::Disable),
    };

    // Wrong or missing password yields AuthenticationFailed.
    let no_pass = driver.test_connection(cfg.clone(), None).await;
    assert!(matches!(no_pass, Err(DatabaseError::AuthenticationFailed)), "expected AuthenticationFailed, got {no_pass:?}");
    let bad_pass = driver.test_connection(cfg.clone(), Some(Secret::new("wrong"))).await;
    assert!(matches!(bad_pass, Err(DatabaseError::AuthenticationFailed)), "expected AuthenticationFailed, got {bad_pass:?}");

    // Valid ACL credentials succeed and report Redis version.
    let summary = driver.connect(cfg, Some(Secret::new("s3cr3t"))).await.unwrap();
    assert_eq!(summary.kind, DatabaseKind::Redis);
    assert_eq!(summary.server_version.as_deref(), Some("Redis 7.2.4"));

    // Schemas & @KEYSPACE report db0..db3 with live key counts.
    let schemas = driver.list_schemas(&summary.id).await.unwrap();
    assert_eq!(schemas.len(), 4);
    assert_eq!(schemas[0].name, "db0");

    let ks = driver
        .execute_query(
            &summary.id,
            QueryRequest { query_id: QueryId("q-ks".into()), sql: "@KEYSPACE".into(), max_rows: 100, allow_mutation: false },
        )
        .await
        .unwrap();
    assert_eq!(ks.rows[0].0[2], Value::Int(7));
    assert_eq!(ks.rows[2].0[2], Value::Int(1));

    // @SCAN filters by pattern and pipelines TYPE + PTTL.
    let scanned = driver
        .execute_query(
            &summary.id,
            QueryRequest { query_id: QueryId("q-scan".into()), sql: "@SCAN 0 0 user:* 50".into(), max_rows: 100, allow_mutation: false },
        )
        .await
        .unwrap();
    assert_eq!(scanned.rows.len(), 1);
    assert_eq!(scanned.rows[0].0[1], Value::Text("user:1".into()));
    assert_eq!(scanned.rows[0].0[2], Value::Text("string".into()));
    assert_eq!(scanned.rows[0].0[3], Value::Int(60_000));

    // @INSPECT decodes all 6 Redis data types + binary strings cleanly.
    for (key, expected_type, min_rows) in [
        ("user:1", "string", 1),
        ("bin:raw", "string", 1),
        ("order:9", "hash", 2),
        ("queue:jobs", "list", 2),
        ("tags:hot", "set", 2),
        ("rank:daily", "zset", 2),
        ("events:audit", "stream", 1),
    ] {
        let insp = driver
            .execute_query(
                &summary.id,
                QueryRequest {
                    query_id: QueryId(format!("q-insp-{key}")),
                    sql: format!("@INSPECT 0 \"{key}\" 100"),
                    max_rows: 200,
                    allow_mutation: false,
                },
            )
            .await
            .unwrap();
        assert!(insp.rows.len() >= min_rows, "{key}");
        assert_eq!(insp.rows[0].0[0], Value::Text(expected_type.into()), "{key}");
        if key == "bin:raw" {
            assert_eq!(insp.rows[0].0[5], Value::Bytes(vec![0x00, 0xff, 0xfe]));
        }
    }

    // Mutations are refused unless allow_mutation=true (including via @DB).
    let blocked = driver
        .execute_query(
            &summary.id,
            QueryRequest {
                query_id: QueryId("q-mut-block".into()),
                sql: "@DB 2 SET demo:k hello".into(),
                max_rows: 100,
                allow_mutation: false,
            },
        )
        .await;
    assert!(matches!(blocked, Err(DatabaseError::MutationNotConfirmed)));

    // With allow_mutation=true, @DB targets db2 atomically and HGETALL formats field/value columns.
    let set_ok = driver
        .execute_query(
            &summary.id,
            QueryRequest {
                query_id: QueryId("q-mut-ok".into()),
                sql: "@DB 2 SET demo:k hello".into(),
                max_rows: 100,
                allow_mutation: true,
            },
        )
        .await
        .unwrap();
    assert_eq!(set_ok.rows[0].0[0], Value::Text("OK".into()));

    let got = driver
        .execute_query(
            &summary.id,
            QueryRequest {
                query_id: QueryId("q-get-db2".into()),
                sql: "@DB 2 GET demo:k".into(),
                max_rows: 100,
                allow_mutation: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(got.rows[0].0[0], Value::Text("hello".into()));

    let hget = driver
        .execute_query(
            &summary.id,
            QueryRequest {
                query_id: QueryId("q-hget".into()),
                sql: "@DB 0 HGETALL order:9".into(),
                max_rows: 100,
                allow_mutation: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(hget.columns[0].name, "field");
    assert_eq!(hget.columns[1].name, "value");
    assert_eq!(hget.rows.len(), 2);

    driver.disconnect(&summary.id).await.unwrap();
}

#[tokio::test]
async fn passwordless_redis_connects_without_secret_and_handles_select_and_errors() {
    let mut store = MockStore::default();
    store.dbs.entry(0).or_default().insert("k".into(), (Entry::Str(b"v0".to_vec()), -1));
    store.dbs.entry(1).or_default().insert("k".into(), (Entry::Str(b"v1".to_vec()), -1));
    let port = spawn_mock_redis(Arc::new(Mutex::new(store))).await;

    let driver = RedisDriver::new();
    let cfg = ConnectionConfig::Redis {
        host: "127.0.0.1".into(),
        port,
        database: 0,
        user: None,
        ssl_mode: None,
    };
    let summary = driver.connect(cfg, None).await.unwrap();
    let r0 = driver
        .execute_query(
            &summary.id,
            QueryRequest { query_id: QueryId("q1".into()), sql: "GET k".into(), max_rows: 10, allow_mutation: false },
        )
        .await
        .unwrap();
    assert_eq!(r0.rows[0].0[0], Value::Text("v0".into()));

    // SELECT updates the session's active DB for subsequent console commands.
    driver
        .execute_query(
            &summary.id,
            QueryRequest { query_id: QueryId("q2".into()), sql: "SELECT 1".into(), max_rows: 10, allow_mutation: false },
        )
        .await
        .unwrap();
    let r1 = driver
        .execute_query(
            &summary.id,
            QueryRequest { query_id: QueryId("q3".into()), sql: "GET k".into(), max_rows: 10, allow_mutation: false },
        )
        .await
        .unwrap();
    assert_eq!(r1.rows[0].0[0], Value::Text("v1".into()));

    // Server error surfaces as DatabaseError::Query with server diagnostic context.
    let err = driver
        .execute_query(
            &summary.id,
            QueryRequest { query_id: QueryId("q4".into()), sql: "NO_SUCH_CMD".into(), max_rows: 10, allow_mutation: true },
        )
        .await;
    match err {
        Err(DatabaseError::Query { message, .. }) => {
            assert!(message.contains("[server: Redis "), "expected server context in error: {message}");
        }
        other => panic!("expected Query error, got {other:?}"),
    }

    driver.disconnect(&summary.id).await.unwrap();
}

#[test]
fn parse_server_version_handles_redis_derivatives_and_cluster() {
    use docklet_ext_redis::parse_server_version;

    assert_eq!(
        parse_server_version("valkey_version:8.0.1\nredis_version:7.2.4\n"),
        Some("Valkey 8.0.1".into())
    );
    assert_eq!(
        parse_server_version("dragonfly_version:df-v1.22.0\nredis_version:7.2.0\n"),
        Some("Dragonfly df-v1.22.0".into())
    );
    assert_eq!(
        parse_server_version("garnet_version:1.0.35\nredis_version:7.2.0\n"),
        Some("Garnet 1.0.35".into())
    );
    assert_eq!(
        parse_server_version("keydb_version:6.3.4\nredis_version:6.2.0\n"),
        Some("KeyDB 6.3.4".into())
    );
    assert_eq!(
        parse_server_version("kvrocks_version:2.9.0\nredis_version:4.0.0\n"),
        Some("Kvrocks 2.9.0".into())
    );
    assert_eq!(
        parse_server_version("tair_version:1.2.3\nredis_version:6.0.0\ncluster_enabled:1\n"),
        Some("Tair 1.2.3 (Cluster)".into())
    );
    assert_eq!(
        parse_server_version("server_name:Upstash\nredis_version:6.2.6\n"),
        Some("Upstash (Redis 6.2.6)".into())
    );
    assert_eq!(
        parse_server_version("redis_version:7.4.1\nredis_mode:cluster\n"),
        Some("Redis 7.4.1 (Cluster)".into())
    );
}
