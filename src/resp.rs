//! Binary-safe RESP2 / RESP3 wire protocol encoder, decoder, and async stream transport.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;

const MAX_DEPTH: usize = 64;
const MAX_BULK_BYTES: usize = 64 * 1024 * 1024;
const MAX_COLLECTION_LEN: usize = 1_000_000;
const MAX_LINE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, PartialEq)]
pub enum RespValue {
    SimpleString(String),
    Error(String),
    Integer(i64),
    BulkString(Vec<u8>),
    Null,
    Array(Vec<RespValue>),
    Double(f64),
    Boolean(bool),
    BigNumber(String),
    Map(Vec<(RespValue, RespValue)>),
}

impl RespValue {
    pub fn as_lossy_string(&self) -> Option<String> {
        match self {
            RespValue::SimpleString(s) | RespValue::BigNumber(s) => Some(s.clone()),
            RespValue::BulkString(b) => Some(String::from_utf8_lossy(b).into_owned()),
            RespValue::Integer(n) => Some(n.to_string()),
            RespValue::Double(f) => Some(f.to_string()),
            RespValue::Boolean(b) => Some(b.to_string()),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            RespValue::Integer(n) => Some(*n),
            RespValue::BulkString(b) => std::str::from_utf8(b).ok()?.trim().parse().ok(),
            RespValue::SimpleString(s) | RespValue::BigNumber(s) => s.trim().parse().ok(),
            _ => None,
        }
    }

    pub fn into_bytes(self) -> Option<Vec<u8>> {
        match self {
            RespValue::BulkString(b) => Some(b),
            RespValue::SimpleString(s) | RespValue::BigNumber(s) => Some(s.into_bytes()),
            RespValue::Integer(n) => Some(n.to_string().into_bytes()),
            RespValue::Double(f) => Some(f.to_string().into_bytes()),
            RespValue::Boolean(b) => Some(b.to_string().into_bytes()),
            _ => None,
        }
    }
}

pub enum RedisStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for RedisStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            RedisStream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            RedisStream::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for RedisStream {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            RedisStream::Plain(s) => Pin::new(s).poll_write(cx, buf),
            RedisStream::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            RedisStream::Plain(s) => Pin::new(s).poll_flush(cx),
            RedisStream::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            RedisStream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            RedisStream::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

pub struct RespConn {
    reader: BufReader<RedisStream>,
}

impl RespConn {
    pub fn new(stream: RedisStream) -> Self {
        Self { reader: BufReader::with_capacity(64 * 1024, stream) }
    }

    pub async fn command(&mut self, args: &[Vec<u8>]) -> io::Result<RespValue> {
        let mut buf = Vec::with_capacity(64);
        encode_command_into(args, &mut buf);
        self.reader.get_mut().write_all(&buf).await?;
        self.reader.get_mut().flush().await?;
        read_value(&mut self.reader, 0).await
    }

    pub async fn pipeline(&mut self, commands: &[Vec<Vec<u8>>]) -> io::Result<Vec<RespValue>> {
        if commands.is_empty() {
            return Ok(Vec::new());
        }
        let mut buf = Vec::with_capacity(commands.len() * 32);
        for cmd in commands {
            encode_command_into(cmd, &mut buf);
        }
        self.reader.get_mut().write_all(&buf).await?;
        self.reader.get_mut().flush().await?;
        let mut out = Vec::with_capacity(commands.len());
        for _ in 0..commands.len() {
            out.push(read_value(&mut self.reader, 0).await?);
        }
        Ok(out)
    }
}

pub fn encode_command(args: &[Vec<u8>]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(64);
    encode_command_into(args, &mut buf);
    buf
}

fn encode_command_into(args: &[Vec<u8>], out: &mut Vec<u8>) {
    use std::io::Write;
    let _ = write!(out, "*{}\r\n", args.len());
    for arg in args {
        let _ = write!(out, "${}\r\n", arg.len());
        out.extend_from_slice(arg);
        out.extend_from_slice(b"\r\n");
    }
}

async fn read_crlf_line<R: AsyncBufReadExt + Unpin>(reader: &mut R) -> io::Result<Vec<u8>> {
    let mut line = Vec::new();
    loop {
        let avail = reader.fill_buf().await?;
        if avail.is_empty() {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "Redis 连接已意外断开"));
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if line.len() + take > MAX_LINE_BYTES {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "Redis 响应行超过长度上限"));
            }
            line.extend_from_slice(&avail[..take]);
            reader.consume(take);
            break;
        }
        let len = avail.len();
        if line.len() + len > MAX_LINE_BYTES {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "Redis 响应行超过长度上限"));
        }
        line.extend_from_slice(avail);
        reader.consume(len);
    }
    if line.ends_with(b"\r\n") {
        line.truncate(line.len() - 2);
    } else if line.ends_with(b"\n") {
        line.truncate(line.len() - 1);
    }
    Ok(line)
}

fn parse_len(bytes: &[u8]) -> io::Result<i64> {
    std::str::from_utf8(bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "无效的 RESP 整数长度"))?
        .trim()
        .parse::<i64>()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "无效的 RESP 整数"))
}

pub fn read_value<'a, R: AsyncBufReadExt + AsyncReadExt + Unpin + Send>(
    reader: &'a mut R,
    depth: usize,
) -> Pin<Box<dyn std::future::Future<Output = io::Result<RespValue>> + Send + 'a>> {
    Box::pin(async move {
        if depth > MAX_DEPTH {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "RESP 嵌套深度超过上限"));
        }
        let line = read_crlf_line(reader).await?;
        if line.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "收到空的 RESP 帧"));
        }
        let prefix = line[0];
        let body = &line[1..];
        match prefix {
            b'+' => Ok(RespValue::SimpleString(String::from_utf8_lossy(body).into_owned())),
            b'-' => Ok(RespValue::Error(String::from_utf8_lossy(body).into_owned())),
            b':' => Ok(RespValue::Integer(parse_len(body)?)),
            b'(' => Ok(RespValue::BigNumber(String::from_utf8_lossy(body).into_owned())),
            b'_' => Ok(RespValue::Null),
            b'#' => match body {
                b"t" | b"T" => Ok(RespValue::Boolean(true)),
                b"f" | b"F" => Ok(RespValue::Boolean(false)),
                _ => Err(io::Error::new(io::ErrorKind::InvalidData, "无效的 RESP3 布尔值")),
            },
            b',' => {
                let s = String::from_utf8_lossy(body);
                let f = match s.as_ref() {
                    "inf" | "+inf" => f64::INFINITY,
                    "-inf" => f64::NEG_INFINITY,
                    "nan" => f64::NAN,
                    other => other
                        .parse::<f64>()
                        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "无效的 RESP3 浮点数"))?,
                };
                Ok(RespValue::Double(f))
            }
            b'$' | b'!' | b'=' => {
                let len = parse_len(body)?;
                if len < 0 {
                    return Ok(RespValue::Null);
                }
                let n = len as usize;
                if n > MAX_BULK_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("单条 Redis 值体积过大（{n} 字节，上限 {MAX_BULK_BYTES} 字节）"),
                    ));
                }
                let mut data = vec![0u8; n];
                reader.read_exact(&mut data).await?;
                let mut crlf = [0u8; 2];
                reader.read_exact(&mut crlf).await?;
                if crlf != *b"\r\n" {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "RESP Bulk 字符串缺少 CRLF 结尾"));
                }
                match prefix {
                    b'!' => Ok(RespValue::Error(String::from_utf8_lossy(&data).into_owned())),
                    b'=' => {
                        // Verbatim string format: "txt:payload" (3-byte encoding + ':')
                        let stripped = if data.len() >= 4 && data[3] == b':' {
                            data[4..].to_vec()
                        } else {
                            data
                        };
                        Ok(RespValue::BulkString(stripped))
                    }
                    _ => Ok(RespValue::BulkString(data)),
                }
            }
            b'*' | b'~' | b'>' => {
                let len = parse_len(body)?;
                if len < 0 {
                    return Ok(RespValue::Null);
                }
                let n = len as usize;
                if n > MAX_COLLECTION_LEN {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "RESP 数组元素数超过上限"));
                }
                let mut items = Vec::with_capacity(n.min(4096));
                for _ in 0..n {
                    items.push(read_value(reader, depth + 1).await?);
                }
                Ok(RespValue::Array(items))
            }
            b'%' => {
                let len = parse_len(body)?;
                if len < 0 {
                    return Ok(RespValue::Null);
                }
                let n = len as usize;
                if n > MAX_COLLECTION_LEN {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "RESP Map 项数超过上限"));
                }
                let mut pairs = Vec::with_capacity(n.min(4096));
                for _ in 0..n {
                    let k = read_value(reader, depth + 1).await?;
                    let v = read_value(reader, depth + 1).await?;
                    pairs.push((k, v));
                }
                Ok(RespValue::Map(pairs))
            }
            b'|' => {
                // RESP3 attribute prefix: skip attribute map, then return the following real value.
                let len = parse_len(body)?;
                if len > 0 {
                    let n = (len as usize).min(MAX_COLLECTION_LEN);
                    for _ in 0..n {
                        let _ = read_value(reader, depth + 1).await?;
                        let _ = read_value(reader, depth + 1).await?;
                    }
                }
                read_value(reader, depth + 1).await
            }
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("无法识别的 RESP 类型字节 0x{other:02x}（目标端口可能不是 Redis 服务）"),
            )),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::BufReader;

    async fn decode(raw: &[u8]) -> io::Result<RespValue> {
        let mut r = BufReader::new(raw);
        read_value(&mut r, 0).await
    }

    #[tokio::test]
    async fn encodes_and_decodes_resp2_and_resp3() {
        let cmd = encode_command(&[b"SET".to_vec(), b"k:1".to_vec(), b"hello\r\nworld".to_vec()]);
        assert_eq!(cmd, b"*3\r\n$3\r\nSET\r\n$3\r\nk:1\r\n$12\r\nhello\r\nworld\r\n");

        assert_eq!(decode(b"+OK\r\n").await.unwrap(), RespValue::SimpleString("OK".into()));
        assert_eq!(decode(b"-WRONGPASS invalid\r\n").await.unwrap(), RespValue::Error("WRONGPASS invalid".into()));
        assert_eq!(decode(b":42\r\n").await.unwrap(), RespValue::Integer(42));
        assert_eq!(decode(b"$-1\r\n").await.unwrap(), RespValue::Null);
        assert_eq!(decode(b"_\r\n").await.unwrap(), RespValue::Null);
        assert_eq!(decode(b"#t\r\n").await.unwrap(), RespValue::Boolean(true));
        assert_eq!(decode(b",3.5\r\n").await.unwrap(), RespValue::Double(3.5));
        assert_eq!(
            decode(b"$5\r\n\x00\xffabc\r\n").await.unwrap(),
            RespValue::BulkString(vec![0x00, 0xff, b'a', b'b', b'c'])
        );
        assert_eq!(
            decode(b"%1\r\n$1\r\na\r\n:7\r\n").await.unwrap(),
            RespValue::Map(vec![(RespValue::BulkString(b"a".to_vec()), RespValue::Integer(7))])
        );
    }

    #[tokio::test]
    async fn rejects_excessive_bulk_length_and_invalid_prefix() {
        assert!(decode(b"$999999999\r\n").await.is_err());
        assert!(decode(b"HTTP/1.1 200 OK\r\n").await.is_err());
    }
}
