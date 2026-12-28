//! Frames on a stream: four bytes with the length, then the content. `crates/iroh-web` has this file, too.
use super::{broken, MAX_FRAME};
use anyhow::{ensure, Result};
use iroh::endpoint::{RecvStream, SendStream};

pub async fn write(s: &mut SendStream, frame: &[u8]) -> Result<()> {
    ensure!(frame.len() <= MAX_FRAME, "Iroh frame too large: {}", frame.len());
    let all = async {
        s.write_all(&(frame.len() as u32).to_be_bytes()).await?;
        s.write_all(frame).await
    };
    all.await.map_err(|e| broken(e.to_string()))
}
/// None at the end of the stream, if it does not come in the middle of a frame.
pub async fn read(s: &mut RecvStream) -> Result<Option<Vec<u8>>> {
    let (mut head, mut have) = ([0; 4], 0);
    while have < 4 {
        match s.read(&mut head[have..]).await.map_err(|e| broken(e.to_string()))? {
            Some(n) => have += n,
            None if have == 0 => return Ok(None),
            None => return Err(broken("Iroh stream closed")),
        }
    }
    let size = u32::from_be_bytes(head) as usize;
    ensure!(size <= MAX_FRAME, "Iroh frame too large: {size}");
    // Memory only for what has arrived: anybody can announce a lot.
    let mut out = vec![];
    while out.len() < size {
        let at = out.len();
        out.resize(size.min(at + (64 << 10)), 0);
        let n = s.read(&mut out[at..]).await.map_err(|e| broken(e.to_string()))?;
        out.truncate(at + n.ok_or_else(|| broken("Iroh stream closed"))?);
    }
    Ok(Some(out))
}
