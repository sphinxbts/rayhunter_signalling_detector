#[cfg(debug_assertions)]
macro_rules! get_file {
    ($var:literal) => {{
        let path = env!($var);
        match ::std::fs::read(path) {
            Ok(bytes) => bytes.leak() as &'static [u8],
            Err(e) => panic!("Failed to read file for {}: {}", $var, e),
        }
    }};
}

#[cfg(all(not(debug_assertions), not(feature = "tplink-only")))]
macro_rules! get_file {
    ($var:literal) => {{
        const _: () = assert!(
            !env!($var).is_empty(),
            concat!($var, " was not bundled at build time"),
        );
        include_bytes!(env!($var)) as &'static [u8]
    }};
}

#[cfg(all(not(debug_assertions), feature = "tplink-only"))]
macro_rules! get_file {
    ("FILE_RAYHUNTER_DAEMON") => {{
        const _: () = assert!(
            !env!("FILE_RAYHUNTER_DAEMON").is_empty(),
            "daemon was not bundled"
        );
        include_bytes!(env!("FILE_RAYHUNTER_DAEMON")) as &'static [u8]
    }};
    ($var:literal) => {{ $crate::files::unavailable_payload($var) }};
}

#[cfg(all(not(debug_assertions), feature = "tplink-only"))]
pub(crate) fn unavailable_payload(name: &str) -> &'static [u8] {
    panic!("{name} unavailable in TP-Link-only installer")
}

pub(crate) use get_file;
