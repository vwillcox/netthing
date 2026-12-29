//! The subset of ASN.1 BER/DER that SNMP, X.509 certificates and SPNEGO need.

pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes: Vec<u8> = len.to_be_bytes().into_iter().skip_while(|b| *b == 0).collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend(bytes);
    }
    out.extend_from_slice(content);
    out
}

/// Walks the elements of one level: each `next` returns a tag and its content.
pub struct Reader<'a> {
    pub buf: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Reader { buf }
    }

    pub fn next(&mut self) -> Option<(u8, &'a [u8])> {
        let (&tag, rest) = self.buf.split_first()?;
        let (&first, mut rest) = rest.split_first()?;
        let len = if first & 0x80 == 0 {
            first as usize
        } else {
            let n = (first & 0x7f) as usize;
            if n > 4 || rest.len() < n {
                return None;
            }
            let len = rest[..n].iter().fold(0usize, |acc, b| acc << 8 | *b as usize);
            rest = &rest[n..];
            len
        };
        let content = rest.get(..len)?;
        self.buf = &rest[len..];
        Some((tag, content))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let long = vec![7u8; 300];
        let msg = [tlv(0x04, b"hi"), tlv(0x30, &long)].concat();
        let mut r = Reader::new(&msg);
        assert_eq!(r.next(), Some((0x04, &b"hi"[..])));
        assert_eq!(r.next().map(|(t, c)| (t, c.len())), Some((0x30, 300)));
        assert_eq!(r.next(), None);
    }
}
