//! A SMALL XML READER for Route 53's answers: elements, their text, their
//! children — namespaces' prefixes and attributes dropped, entities and
//! character references read, CDATA kept, comments and declarations
//! skipped. Enough for an API's answer, not a general parser.

/// One element.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct El {
    pub name: String,
    pub text: String,
    pub kids: Vec<El>,
}

impl El {
    /// The first child named `n`.
    pub fn child(&self, n: &str) -> Option<&El> {
        self.kids.iter().find(|k| k.name == n)
    }
    /// The children named `n`.
    pub fn all<'a>(&'a self, n: &'a str) -> impl Iterator<Item = &'a El> + 'a {
        self.kids.iter().filter(move |k| k.name == n)
    }
    /// The text of the first child named `n` (`""` when none).
    pub fn text_of(&self, n: &str) -> String {
        self.child(n).map(|k| k.text.clone()).unwrap_or_default()
    }
    /// The element as XML again, its children in their order.
    pub fn write(&self) -> String {
        let inner: String = if self.kids.is_empty() { escape(&self.text) } else { self.kids.iter().map(El::write).collect() };
        format!("<{0}>{inner}</{0}>", self.name)
    }
    /// The first element named `n` at any depth (itself first).
    pub fn find(&self, n: &str) -> Option<&El> {
        if self.name == n {
            return Some(self);
        }
        self.kids.iter().find_map(|k| k.find(n))
    }
}

/// `&`, `<`, `>`, `"` and `'` escaped.
pub fn escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&apos;")
}

fn unescape(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let Some(end) = rest.find(';').filter(|e| *e <= 10) else {
            out.push('&');
            rest = &rest[1..];
            continue;
        };
        let ent = &rest[1..end];
        let c = match ent {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ if ent.starts_with("#x") => u32::from_str_radix(&ent[2..], 16).ok().and_then(char::from_u32),
            _ if ent.starts_with('#') => ent[1..].parse::<u32>().ok().and_then(char::from_u32),
            _ => None,
        };
        match c {
            Some(c) => {
                out.push(c);
                rest = &rest[end + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// The document's root element.
pub fn parse(doc: &str) -> Result<El, String> {
    let mut stack: Vec<El> = vec![El::default()];
    let mut rest = doc;
    let bad = |why: &str| format!("an answer that is no XML ({why})");
    while !rest.is_empty() {
        let Some(lt) = rest.find('<') else {
            stack.last_mut().ok_or_else(|| bad("no element"))?.text.push_str(&unescape(rest));
            break;
        };
        if lt > 0 {
            stack.last_mut().ok_or_else(|| bad("no element"))?.text.push_str(&unescape(&rest[..lt]));
        }
        rest = &rest[lt..];
        if let Some(r) = rest.strip_prefix("<!--") {
            rest = r.find("-->").map(|e| &r[e + 3..]).ok_or_else(|| bad("an open comment"))?;
        } else if let Some(r) = rest.strip_prefix("<![CDATA[") {
            let e = r.find("]]>").ok_or_else(|| bad("an open CDATA"))?;
            stack.last_mut().ok_or_else(|| bad("no element"))?.text.push_str(&r[..e]);
            rest = &r[e + 3..];
        } else if rest.starts_with("<?") || rest.starts_with("<!") {
            rest = rest.find('>').map(|e| &rest[e + 1..]).ok_or_else(|| bad("an open declaration"))?;
        } else if let Some(r) = rest.strip_prefix("</") {
            let e = r.find('>').ok_or_else(|| bad("an open end tag"))?;
            let name = local(r[..e].trim());
            let mut el = stack.pop().ok_or_else(|| bad("an end tag too many"))?;
            if el.name != name || stack.is_empty() {
                return Err(bad(&format!("</{name}> closes <{}>", el.name)));
            }
            if !el.kids.is_empty() && el.text.trim().is_empty() {
                el.text.clear();
            }
            stack.last_mut().ok_or_else(|| bad("no element"))?.kids.push(el);
            rest = &r[e + 1..];
        } else {
            let e = rest.find('>').ok_or_else(|| bad("an open tag"))?;
            let tag = &rest[1..e];
            let closed = tag.ends_with('/');
            let tag = tag.trim_end_matches('/');
            let name = local(tag.split_whitespace().next().unwrap_or(""));
            let el = El { name: name.to_string(), ..El::default() };
            if closed {
                stack.last_mut().ok_or_else(|| bad("no element"))?.kids.push(el);
            } else {
                stack.push(el);
            }
            rest = &rest[e + 1..];
        }
    }
    if stack.len() != 1 {
        return Err(bad("an element not closed"));
    }
    stack.pop().and_then(|d| d.kids.into_iter().next()).ok_or_else(|| bad("no element"))
}

/// A name without its namespace's prefix.
fn local(n: &str) -> &str {
    n.rsplit(':').next().unwrap_or(n)
}
