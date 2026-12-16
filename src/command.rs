//! Redis command tokenizer, multi-command splitter, and fail-safe read/mutation classifier.

use docklet_driver_api::statement::StatementKind;

/// Splits a multi-line Redis command script into individual tokenized commands.
/// Blank lines and `#` / `--` comment lines are skipped.
pub fn split_commands(input: &str) -> Result<Vec<Vec<Vec<u8>>>, String> {
    let cleaned = input.strip_prefix('\u{FEFF}').unwrap_or(input);
    let mut commands = Vec::new();
    let mut cur_args: Vec<Vec<u8>> = Vec::new();
    let mut cur = Vec::new();
    let mut in_token = false;
    let mut quote: Option<u8> = None;

    let bytes = cleaned.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' && i + 1 < bytes.len() {
                let next = bytes[i + 1];
                if q == b'"' {
                    match next {
                        b'n' => { cur.push(b'\n'); i += 2; continue; }
                        b'r' => { cur.push(b'\r'); i += 2; continue; }
                        b't' => { cur.push(b'\t'); i += 2; continue; }
                        b'\\' => { cur.push(b'\\'); i += 2; continue; }
                        b'"' => { cur.push(b'"'); i += 2; continue; }
                        b'x' | b'X' if i + 3 < bytes.len() => {
                            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 2]), hex_val(bytes[i + 3])) {
                                cur.push((hi << 4) | lo);
                                i += 4;
                                continue;
                            }
                        }
                        _ => {}
                    }
                } else if next == b'\'' || next == b'\\' {
                    cur.push(next);
                    i += 2;
                    continue;
                }
            }
            if b == q {
                quote = None;
                i += 1;
                continue;
            }
            cur.push(b);
            i += 1;
            continue;
        }

        match b {
            b'\r' => { i += 1; }
            b'\n' => {
                if in_token {
                    cur_args.push(std::mem::take(&mut cur));
                    in_token = false;
                }
                if !cur_args.is_empty() {
                    commands.push(std::mem::take(&mut cur_args));
                }
                i += 1;
            }
            b' ' | b'\t' => {
                if in_token {
                    cur_args.push(std::mem::take(&mut cur));
                    in_token = false;
                }
                i += 1;
            }
            b'#' if !in_token => {
                while i < bytes.len() && bytes[i] != b'\n' { i += 1; }
            }
            b'-' if !in_token && i + 1 < bytes.len() && bytes[i + 1] == b'-' => {
                while i < bytes.len() && bytes[i] != b'\n' { i += 1; }
            }
            b'"' | b'\'' if !in_token => {
                quote = Some(b);
                in_token = true;
                i += 1;
            }
            _ => {
                in_token = true;
                cur.push(b);
                i += 1;
            }
        }
    }

    if quote.is_some() {
        return Err("Redis 命令中存在未闭合的引号".into());
    }
    if in_token {
        cur_args.push(cur);
    }
    if !cur_args.is_empty() {
        commands.push(cur_args);
    }
    Ok(commands)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn arg_upper(args: &[Vec<u8>], idx: usize) -> String {
    args.get(idx)
        .map(|a| String::from_utf8_lossy(a).to_ascii_uppercase())
        .unwrap_or_default()
}

/// Fail-safe classifier: returns `StatementKind::Read` ONLY for strictly non-mutating commands.
/// Handles Docklet internal helpers (`@KEYSPACE`, `@SCAN`, `@INSPECT`) and `@DB <n> <cmd...>`.
pub fn classify_command(args: &[Vec<u8>]) -> StatementKind {
    if args.is_empty() {
        return StatementKind::Read;
    }
    let first = arg_upper(args, 0);
    if first == "@DB" {
        return if args.len() >= 3 {
            classify_command(&args[2..])
        } else {
            StatementKind::Mutation
        };
    }
    if matches!(first.as_str(), "@KEYSPACE" | "@SCAN" | "@INSPECT") {
        return StatementKind::Read;
    }

    let sub = arg_upper(args, 1);
    match first.as_str() {
        // Connection / server read-only inspection
        "PING" | "ECHO" | "INFO" | "DBSIZE" | "TIME" | "ROLE" | "LASTSAVE" | "SELECT" => StatementKind::Read,
        // Key read-only inspection
        "TYPE" | "TTL" | "PTTL" | "EXPIRETIME" | "PEXPIRETIME" | "EXISTS" | "KEYS" | "SCAN"
        | "RANDOMKEY" | "DUMP" | "TOUCH" => StatementKind::Read,
        // Strings
        "GET" | "MGET" | "STRLEN" | "GETRANGE" | "SUBSTR" | "GETBIT" | "BITCOUNT" | "BITPOS"
        | "LCS" | "BITFIELD_RO" => StatementKind::Read,
        // Hashes
        "HGET" | "HMGET" | "HGETALL" | "HKEYS" | "HVALS" | "HLEN" | "HEXISTS" | "HSTRLEN"
        | "HSCAN" | "HRANDFIELD" => StatementKind::Read,
        // Lists
        "LLEN" | "LRANGE" | "LINDEX" | "LPOS" => StatementKind::Read,
        // Sets
        "SCARD" | "SMEMBERS" | "SISMEMBER" | "SMISMEMBER" | "SRANDMEMBER" | "SDIFF" | "SINTER"
        | "SINTERCARD" | "SUNION" | "SSCAN" => StatementKind::Read,
        // Sorted Sets
        "ZCARD" | "ZCOUNT" | "ZLEXCOUNT" | "ZRANGE" | "ZRANGEBYLEX" | "ZRANGEBYSCORE"
        | "ZREVRANGE" | "ZREVRANGEBYLEX" | "ZREVRANGEBYSCORE" | "ZRANK" | "ZREVRANK"
        | "ZSCORE" | "ZMSCORE" | "ZSCAN" | "ZRANDMEMBER" | "ZDIFF" | "ZINTER" | "ZINTERCARD"
        | "ZUNION" => StatementKind::Read,
        // Streams
        "XLEN" | "XRANGE" | "XREVRANGE" | "XINFO" | "XPENDING" | "XREAD" => StatementKind::Read,
        // Geo & HyperLogLog & JSON module reads
        "GEOPOS" | "GEODIST" | "GEOHASH" | "GEOSEARCH" | "GEORADIUS_RO" | "GEORADIUSBYMEMBER_RO"
        | "PFCOUNT" | "JSON.GET" | "JSON.MGET" | "JSON.TYPE" | "JSON.STRLEN" | "JSON.ARRLEN"
        | "JSON.OBJKEYS" | "JSON.OBJLEN" => StatementKind::Read,
        // Sort
        "SORT_RO" => StatementKind::Read,
        "SORT" => {
            if args.iter().skip(2).any(|a| String::from_utf8_lossy(a).eq_ignore_ascii_case("STORE")) {
                StatementKind::Mutation
            } else {
                StatementKind::Read
            }
        }
        // Subcommand-gated commands
        "MEMORY" => {
            if matches!(sub.as_str(), "USAGE" | "STATS" | "DOCTOR" | "MALLOC-STATS" | "HELP") {
                StatementKind::Read
            } else {
                StatementKind::Mutation
            }
        }
        "OBJECT" => {
            if matches!(sub.as_str(), "ENCODING" | "FREQ" | "IDLETIME" | "REFCOUNT" | "HELP") {
                StatementKind::Read
            } else {
                StatementKind::Mutation
            }
        }
        "CONFIG" => {
            if sub == "GET" { StatementKind::Read } else { StatementKind::Mutation }
        }
        "CLIENT" => {
            if matches!(sub.as_str(), "LIST" | "ID" | "GETNAME" | "INFO" | "GETREDIR" | "TRACKINGINFO" | "HELP") {
                StatementKind::Read
            } else {
                StatementKind::Mutation
            }
        }
        "ACL" => {
            if matches!(sub.as_str(), "LIST" | "USERS" | "GETUSER" | "CAT" | "WHOAMI" | "LOG" | "DRYRUN" | "HELP") {
                StatementKind::Read
            } else {
                StatementKind::Mutation
            }
        }
        "SLOWLOG" => {
            if matches!(sub.as_str(), "GET" | "LEN" | "HELP") { StatementKind::Read } else { StatementKind::Mutation }
        }
        "LATENCY" => {
            if matches!(sub.as_str(), "LATEST" | "HISTORY" | "GRAPH" | "DOCTOR" | "HISTOGRAM" | "HELP") {
                StatementKind::Read
            } else {
                StatementKind::Mutation
            }
        }
        "CLUSTER" => {
            if matches!(
                sub.as_str(),
                "INFO" | "NODES" | "SLOTS" | "SHARDS" | "KEYSLOT" | "COUNTKEYSINSLOT" | "GETKEYSINSLOT" | "MYID" | "MYSHARDID" | "REPLICAS" | "SLAVES" | "LINKS" | "HELP"
            ) {
                StatementKind::Read
            } else {
                StatementKind::Mutation
            }
        }
        "COMMAND" => {
            if sub.is_empty() || matches!(sub.as_str(), "COUNT" | "DOCS" | "GETKEYS" | "GETKEYSANDFLAGS" | "INFO" | "LIST" | "HELP") {
                StatementKind::Read
            } else {
                StatementKind::Mutation
            }
        }
        "MODULE" => {
            if sub == "LIST" { StatementKind::Read } else { StatementKind::Mutation }
        }
        "SCRIPT" => {
            if sub == "EXISTS" { StatementKind::Read } else { StatementKind::Mutation }
        }
        "FUNCTION" => {
            if matches!(sub.as_str(), "LIST" | "STATS" | "DUMP" | "HELP") { StatementKind::Read } else { StatementKind::Mutation }
        }
        "PUBSUB" => StatementKind::Read,
        _ => StatementKind::Mutation,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_quoted_binary_and_multiline_commands() {
        let cmds = split_commands(
            r#"
            # comment line
            GET "user:hello world"
            SET 'my key' "line1\nline2\x00" -- inline comment
            "#,
        )
        .unwrap();
        assert_eq!(cmds.len(), 2);
        assert_eq!(cmds[0], vec![b"GET".to_vec(), b"user:hello world".to_vec()]);
        assert_eq!(cmds[1], vec![b"SET".to_vec(), b"my key".to_vec(), b"line1\nline2\x00".to_vec()]);
    }

    #[test]
    fn rejects_unclosed_quotes() {
        assert!(split_commands("GET \"unclosed").is_err());
        assert!(split_commands("GET 'unclosed").is_err());
    }

    #[test]
    fn classifies_reads_and_mutations_safely() {
        for read in [
            "PING",
            "GET user:1",
            "HGETALL order:9",
            "SCAN 0 MATCH user:* COUNT 100",
            "INFO memory",
            "CONFIG GET databases",
            "MEMORY USAGE user:1",
            "SLOWLOG GET 10",
            "@KEYSPACE",
            "@SCAN 0 0 * 100",
            "@INSPECT 0 user:1 200",
            "@DB 2 GET foo",
        ] {
            let cmds = split_commands(read).unwrap();
            assert_eq!(classify_command(&cmds[0]), StatementKind::Read, "{read}");
        }
        for mutation in [
            "SET a 1",
            "DEL a",
            "UNLINK a",
            "FLUSHDB",
            "FLUSHALL",
            "EXPIRE a 60",
            "HSET h f v",
            "LPUSH l x",
            "ZADD z 1 a",
            "CONFIG SET save \"\"",
            "MEMORY PURGE",
            "SLOWLOG RESET",
            "EVAL \"return 1\" 0",
            "SORT mylist STORE out",
            "@DB 0 DEL foo",
            "UNKNOWN_CUSTOM_CMD x",
        ] {
            let cmds = split_commands(mutation).unwrap();
            assert_eq!(classify_command(&cmds[0]), StatementKind::Mutation, "{mutation}");
        }
    }
}
