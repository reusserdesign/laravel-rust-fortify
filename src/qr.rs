//! QR codes as SVG, for authenticator apps to scan.

use std::fmt::Write;

use qrcode::{Color, EcLevel, QrCode};

/// Returns an SVG of `text` as a QR code, 192 pixels square, dark gray on white, as Fortify draws
/// two-factor QR codes. It has no XML declaration, so a page can include it as it is.
///
/// ```
/// let svg = laravel_fortify::qr_code_svg("otpauth://totp/Acme:taylor?secret=SECRET").unwrap();
///
/// assert!(svg.starts_with("<svg"));
/// ```
///
/// # Errors
///
/// Fails when `text` is too long for a QR code.
pub fn qr_code_svg(text: &str) -> laravel::Result<String> {
    let code = QrCode::with_error_correction_level(text, EcLevel::L)
        .map_err(|error| laravel::abort_with(500, format!("The QR code couldn't be drawn: {error}.")))?;
    let size = code.width();
    let colors = code.to_colors();

    // One path of the dark modules, each run of them in a row as one rectangle, in a view box of one
    // unit per module...
    let mut path = String::new();
    for y in 0..size {
        let mut x = 0;
        while x < size {
            if colors[y * size + x] != Color::Dark {
                x += 1;
                continue;
            }
            let start = x;
            while x < size && colors[y * size + x] == Color::Dark {
                x += 1;
            }
            let run = x - start;
            let _ = write!(path, "M{start} {y}h{run}v1h-{run}z");
        }
    }

    Ok(format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" version=\"1.1\" width=\"192\" height=\"192\" \
         viewBox=\"0 0 {size} {size}\" shape-rendering=\"crispEdges\">\
         <rect x=\"0\" y=\"0\" width=\"{size}\" height=\"{size}\" fill=\"#ffffff\"/>\
         <path fill=\"#2d3748\" d=\"{path}\"/></svg>"
    ))
}
