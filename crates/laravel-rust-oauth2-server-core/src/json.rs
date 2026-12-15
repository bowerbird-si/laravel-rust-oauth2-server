//! Strict bounded JSON parser that rejects duplicate object keys and deep nesting.

use std::collections::HashSet;
use std::fmt;

use serde::de::{DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};

/// Maximum JSON byte length accepted for JWT segments and encrypted payloads (16 KiB).
pub const MAX_JSON_BYTES: usize = 16 * 1024;

/// Maximum JSON nesting depth accepted by the strict parser.
pub const MAX_JSON_DEPTH: usize = 32;

/// Error returned when strict JSON decoding fails.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum StrictJsonError {
    /// Input exceeded the configured byte length limit.
    TooLarge,
    /// JSON nesting depth exceeded [`MAX_JSON_DEPTH`].
    TooDeep,
    /// An object contained a duplicate member name.
    DuplicateKey,
    /// Input was malformed JSON or had trailing data.
    Malformed,
}

impl fmt::Display for StrictJsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => write!(f, "JSON payload exceeds maximum size"),
            Self::TooDeep => write!(f, "JSON payload exceeds maximum nesting depth"),
            Self::DuplicateKey => write!(f, "JSON object contains duplicate key"),
            Self::Malformed => write!(f, "malformed JSON payload"),
        }
    }
}

impl std::error::Error for StrictJsonError {}

/// Parses a JSON value while enforcing byte size, depth, trailing bytes, and unique object keys.
pub fn parse_strict_json(bytes: &[u8]) -> Result<Value, StrictJsonError> {
    parse_strict_json_with_limits(bytes, MAX_JSON_BYTES, MAX_JSON_DEPTH)
}

/// Parses a JSON value with explicit byte-size and nesting-depth bounds.
pub fn parse_strict_json_with_limits(
    bytes: &[u8],
    max_bytes: usize,
    max_depth: usize,
) -> Result<Value, StrictJsonError> {
    if bytes.len() > max_bytes {
        return Err(StrictJsonError::TooLarge);
    }

    let mut de = serde_json::Deserializer::from_slice(bytes);
    // Disable serde_json's recursion limit only after our own explicit depth checks;
    // keep serde_json default recursion limit as defense-in-depth.
    let value = StrictSeed { depth: 0, max_depth }
        .deserialize(&mut de)
        .map_err(classify_serde_error)?;

    de.end().map_err(|_| StrictJsonError::Malformed)?;
    Ok(value)
}

fn classify_serde_error(err: serde_json::Error) -> StrictJsonError {
    let msg = err.to_string();
    if msg.contains("OAUTH2_DUPLICATE_KEY") {
        StrictJsonError::DuplicateKey
    } else if msg.contains("OAUTH2_TOO_DEEP") {
        StrictJsonError::TooDeep
    } else {
        StrictJsonError::Malformed
    }
}

struct StrictSeed {
    depth: usize,
    max_depth: usize,
}

impl<'de> DeserializeSeed<'de> for StrictSeed {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(StrictVisitor {
            depth: self.depth,
            max_depth: self.max_depth,
        })
    }
}

struct StrictVisitor {
    depth: usize,
    max_depth: usize,
}

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("any valid JSON value")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        serde_json::Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("non-finite float"))
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
        Ok(Value::String(v))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        if self.depth >= self.max_depth {
            return Err(serde::de::Error::custom("OAUTH2_TOO_DEEP"));
        }
        let mut vec = Vec::new();
        while let Some(elem) = seq.next_element_seed(StrictSeed {
            depth: self.depth + 1,
            max_depth: self.max_depth,
        })? {
            vec.push(elem);
        }
        Ok(Value::Array(vec))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        if self.depth >= self.max_depth {
            return Err(serde::de::Error::custom("OAUTH2_TOO_DEEP"));
        }
        let mut out = Map::new();
        let mut seen = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                return Err(serde::de::Error::custom("OAUTH2_DUPLICATE_KEY"));
            }
            let val = map.next_value_seed(StrictSeed {
                depth: self.depth + 1,
                max_depth: self.max_depth,
            })?;
            out.insert(key, val);
        }
        Ok(Value::Object(out))
    }
}
