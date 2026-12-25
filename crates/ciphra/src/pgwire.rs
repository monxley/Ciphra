//! Minimal PostgreSQL Wire Protocol v3 front-end.
//!
//! This is a local, key-holding listener (ADR-0003): the process that
//! speaks pgwire also holds the passphrase and runs the engine. The
//! blind `ciphra-server` stays keyless. Implemented messages:
//! Startup, SSLRequest (refused), Simple Query, RowDescription,
//! DataRow, CommandComplete, ReadyForQuery, ErrorResponse, Terminate.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};

use ciphra_engine::{Engine, QueryResult, Value};

const PROTOCOL_V3: i32 = 196608;
const SSL_REQUEST: i32 = 80877103;
const CANCEL_REQUEST: i32 = 80877102;

/// Serve pgwire on `listener` using an already-open engine.
pub fn serve(listener: TcpListener, mut engine: Engine) -> std::io::Result<()> {
    for stream in listener.incoming() {
        let mut stream = stream?;
        if let Err(err) = handle_client(&mut stream, &mut engine) {
            let _ = write_error(&mut stream, &err.to_string());
        }
    }
    Ok(())
}

fn handle_client(stream: &mut TcpStream, engine: &mut Engine) -> std::io::Result<()> {
    stream.set_nodelay(true)?;
    loop {
        let mut len_buf = [0u8; 4];
        if stream.read_exact(&mut len_buf).is_err() {
            return Ok(());
        }
        let len = i32::from_be_bytes(len_buf);
        if len < 8 {
            return Ok(());
        }
        let mut body = vec![0u8; (len as usize) - 4];
        stream.read_exact(&mut body)?;
        if body.len() < 4 {
            return Ok(());
        }
        let code = i32::from_be_bytes(body[..4].try_into().unwrap());
        if code == SSL_REQUEST {
            stream.write_all(b"N")?;
            continue;
        }
        if code == CANCEL_REQUEST {
            return Ok(());
        }
        if code == PROTOCOL_V3 {
            write_auth_ok(stream)?;
            break;
        }
        write_error(stream, "unsupported startup")?;
        return Ok(());
    }

    loop {
        let mut tag = [0u8; 1];
        if stream.read_exact(&mut tag).is_err() {
            return Ok(());
        }
        let mut len_buf = [0u8; 4];
        stream.read_exact(&mut len_buf)?;
        let len = i32::from_be_bytes(len_buf);
        if len < 4 {
            return Ok(());
        }
        let mut body = vec![0u8; (len as usize) - 4];
        if !body.is_empty() {
            stream.read_exact(&mut body)?;
        }
        match tag[0] {
            b'X' => return Ok(()),
            b'Q' => {
                let sql = cstring(&body);
                handle_query(stream, engine, &sql)?;
            }
            _ => {
                write_error(stream, "unsupported message")?;
                write_ready(stream)?;
            }
        }
    }
}

fn handle_query(stream: &mut TcpStream, engine: &mut Engine, sql: &str) -> std::io::Result<()> {
    let trimmed = sql.trim().trim_end_matches(';').trim();
    if trimmed.is_empty() {
        write_empty_query(stream)?;
        return write_ready(stream);
    }
    let upper = trimmed.to_ascii_uppercase();
    if upper.starts_with("SET ") || upper.starts_with("RESET ") {
        write_command_complete(stream, "SET")?;
        return write_ready(stream);
    }
    if upper.starts_with("SHOW ") {
        write_row_description(stream, &["setting".into()])?;
        write_data_row(stream, &["ciphra".into()])?;
        write_command_complete(stream, "SHOW")?;
        return write_ready(stream);
    }
    if upper == "SELECT VERSION()" || upper == "SELECT VERSION" {
        write_row_description(stream, &["version".into()])?;
        write_data_row(stream, &[format!("Ciphra {}", env!("CARGO_PKG_VERSION"))])?;
        write_command_complete(stream, "SELECT 1")?;
        return write_ready(stream);
    }

    match engine.execute(trimmed) {
        Ok(results) => {
            for result in results {
                write_result(stream, &result)?;
            }
        }
        Err(err) => write_error(stream, &err.to_string())?,
    }
    write_ready(stream)
}

fn write_result(stream: &mut TcpStream, result: &QueryResult) -> std::io::Result<()> {
    match result {
        QueryResult::Rows { columns, rows } => {
            write_row_description(stream, columns)?;
            for row in rows {
                let cells: Vec<String> = row.iter().map(value_text).collect();
                write_data_row(stream, &cells)?;
            }
            write_command_complete(stream, &format!("SELECT {}", rows.len()))?;
        }
        QueryResult::Created(name) => {
            write_command_complete(stream, &format!("CREATE TABLE {name}"))?
        }
        QueryResult::Dropped(name) => {
            write_command_complete(stream, &format!("DROP TABLE {name}"))?
        }
        QueryResult::IndexCreated { .. } => write_command_complete(stream, "CREATE INDEX")?,
        QueryResult::IndexDropped { .. } => write_command_complete(stream, "DROP INDEX")?,
        QueryResult::Inserted(n) => write_command_complete(stream, &format!("INSERT 0 {n}"))?,
        QueryResult::Updated(n) => write_command_complete(stream, &format!("UPDATE {n}"))?,
        QueryResult::Deleted(n) => write_command_complete(stream, &format!("DELETE {n}"))?,
        QueryResult::Begin => write_command_complete(stream, "BEGIN")?,
        QueryResult::Committed => write_command_complete(stream, "COMMIT")?,
        QueryResult::RolledBack => write_command_complete(stream, "ROLLBACK")?,
    }
    Ok(())
}

fn value_text(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn write_auth_ok(stream: &mut TcpStream) -> std::io::Result<()> {
    // AuthenticationOk
    write_msg(stream, b'R', &0i32.to_be_bytes())?;
    write_parameter(stream, "server_version", "15.0-ciphra")?;
    write_parameter(stream, "client_encoding", "UTF8")?;
    write_parameter(stream, "DateStyle", "ISO")?;
    // BackendKeyData
    let mut key = Vec::new();
    key.extend_from_slice(&0i32.to_be_bytes());
    key.extend_from_slice(&0i32.to_be_bytes());
    write_msg(stream, b'K', &key)?;
    write_ready(stream)
}

fn write_parameter(stream: &mut TcpStream, key: &str, value: &str) -> std::io::Result<()> {
    let mut body = Vec::new();
    body.extend_from_slice(key.as_bytes());
    body.push(0);
    body.extend_from_slice(value.as_bytes());
    body.push(0);
    write_msg(stream, b'S', &body)
}

fn write_ready(stream: &mut TcpStream) -> std::io::Result<()> {
    write_msg(stream, b'Z', b"I")
}

fn write_empty_query(stream: &mut TcpStream) -> std::io::Result<()> {
    write_msg(stream, b'I', &[])
}

fn write_command_complete(stream: &mut TcpStream, tag: &str) -> std::io::Result<()> {
    let mut body = tag.as_bytes().to_vec();
    body.push(0);
    write_msg(stream, b'C', &body)
}

fn write_row_description(stream: &mut TcpStream, columns: &[String]) -> std::io::Result<()> {
    let mut body = Vec::new();
    body.extend_from_slice(&(columns.len() as i16).to_be_bytes());
    for name in columns {
        body.extend_from_slice(name.as_bytes());
        body.push(0);
        body.extend_from_slice(&0i32.to_be_bytes()); // table oid
        body.extend_from_slice(&0i16.to_be_bytes()); // attr
        body.extend_from_slice(&25i32.to_be_bytes()); // TEXTOID
        body.extend_from_slice(&(-1i16).to_be_bytes());
        body.extend_from_slice(&(-1i32).to_be_bytes());
        body.extend_from_slice(&0i16.to_be_bytes()); // text format
    }
    write_msg(stream, b'T', &body)
}

fn write_data_row(stream: &mut TcpStream, cells: &[String]) -> std::io::Result<()> {
    let mut body = Vec::new();
    body.extend_from_slice(&(cells.len() as i16).to_be_bytes());
    for cell in cells {
        if cell.is_empty() {
            body.extend_from_slice(&(-1i32).to_be_bytes());
        } else {
            body.extend_from_slice(&(cell.len() as i32).to_be_bytes());
            body.extend_from_slice(cell.as_bytes());
        }
    }
    write_msg(stream, b'D', &body)
}

fn write_error(stream: &mut TcpStream, message: &str) -> std::io::Result<()> {
    let mut body = Vec::new();
    body.push(b'S');
    body.extend_from_slice(b"ERROR");
    body.push(0);
    body.push(b'C');
    body.extend_from_slice(b"XX000");
    body.push(0);
    body.push(b'M');
    body.extend_from_slice(message.as_bytes());
    body.push(0);
    body.push(0);
    write_msg(stream, b'E', &body)
}

fn write_msg(stream: &mut TcpStream, tag: u8, body: &[u8]) -> std::io::Result<()> {
    let mut out = Vec::with_capacity(5 + body.len());
    out.push(tag);
    out.extend_from_slice(&((body.len() + 4) as i32).to_be_bytes());
    out.extend_from_slice(body);
    stream.write_all(&out)
}

fn cstring(buf: &[u8]) -> String {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

/// Open a TCP connection, send a v3 startup, run one simple query and
/// return the decoded DataRow cells. Used by tests.
#[cfg(test)]
pub fn simple_query(addr: &str, sql: &str) -> std::io::Result<Vec<Vec<String>>> {
    let mut stream = TcpStream::connect(addr)?;
    let mut startup = Vec::new();
    startup.extend_from_slice(&PROTOCOL_V3.to_be_bytes());
    startup.extend_from_slice(b"user\0ciphra\0database\0ciphra\0\0");
    let mut frame = Vec::new();
    frame.extend_from_slice(&((startup.len() + 4) as i32).to_be_bytes());
    frame.extend_from_slice(&startup);
    stream.write_all(&frame)?;
    read_until_ready(&mut stream)?;

    let mut q = sql.as_bytes().to_vec();
    q.push(0);
    write_msg(&mut stream, b'Q', &q)?;
    let rows = read_query_rows(&mut stream)?;
    write_msg(&mut stream, b'X', &[])?;
    Ok(rows)
}

#[cfg(test)]
fn read_until_ready(stream: &mut TcpStream) -> std::io::Result<()> {
    loop {
        let (tag, _) = read_msg(stream)?;
        if tag == b'Z' {
            return Ok(());
        }
        if tag == b'E' {
            return Err(std::io::Error::other("startup error"));
        }
    }
}

#[cfg(test)]
fn read_query_rows(stream: &mut TcpStream) -> std::io::Result<Vec<Vec<String>>> {
    let mut rows = Vec::new();
    loop {
        let (tag, body) = read_msg(stream)?;
        match tag {
            b'D' => rows.push(decode_data_row(&body)),
            b'Z' => return Ok(rows),
            b'E' => {
                return Err(std::io::Error::other(format!(
                    "query error: {}",
                    String::from_utf8_lossy(&body)
                )));
            }
            _ => {}
        }
    }
}

#[cfg(test)]
fn decode_data_row(body: &[u8]) -> Vec<String> {
    if body.len() < 2 {
        return Vec::new();
    }
    let n = i16::from_be_bytes(body[..2].try_into().unwrap()) as usize;
    let mut pos = 2usize;
    let mut cells = Vec::new();
    for _ in 0..n {
        if pos + 4 > body.len() {
            break;
        }
        let len = i32::from_be_bytes(body[pos..pos + 4].try_into().unwrap());
        pos += 4;
        if len < 0 {
            cells.push(String::new());
        } else {
            let end = pos + len as usize;
            cells.push(String::from_utf8_lossy(&body[pos..end]).into_owned());
            pos = end;
        }
    }
    cells
}

#[cfg(test)]
fn read_msg(stream: &mut TcpStream) -> std::io::Result<(u8, Vec<u8>)> {
    let mut tag = [0u8; 1];
    stream.read_exact(&mut tag)?;
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf)?;
    let len = i32::from_be_bytes(len_buf);
    let mut body = vec![0u8; (len as usize).saturating_sub(4)];
    if !body.is_empty() {
        stream.read_exact(&mut body)?;
    }
    Ok((tag[0], body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ciphra_engine::Engine;
    use std::net::TcpListener;
    use std::thread;
    use std::time::Duration;

    #[test]
    fn pgwire_tcp_roundtrip_create_insert_select() {
        let dir = ciphra_testutil::tempdir();
        let mut engine = Engine::open_with_iterations(dir.path(), "pgwire-pass", 2).unwrap();
        engine
            .execute("CREATE TABLE t (id INT PRIMARY KEY, name TEXT)")
            .unwrap();
        engine
            .execute("INSERT INTO t VALUES (1, 'alice'), (2, 'bob')")
            .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        thread::spawn(move || {
            let _ = serve(listener, engine);
        });
        thread::sleep(Duration::from_millis(50));

        let rows = simple_query(&addr, "SELECT id, name FROM t WHERE id = 2").unwrap();
        assert_eq!(rows, vec![vec!["2".to_string(), "bob".to_string()]]);
    }
}
