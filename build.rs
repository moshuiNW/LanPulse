use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
    let ico_path = out_dir.join("lanpulse.ico");
    let manifest_path = out_dir.join("LanPulse.manifest");
    let rc_path = out_dir.join("lanpulse.rc");
    let res_path = out_dir.join("lanpulse.res");

    // 1. Generate crisp multi-resolution Windows ICO (16, 24, 32, 48, 64, 128) for all DPI scales
    let ico_bytes = build_ico(&[16, 24, 32, 48, 64, 128]);
    fs::write(&ico_path, ico_bytes).expect("failed to write lanpulse.ico");

    // 2. Generate Windows Per-Monitor V2 DPI-aware application manifest
    let manifest = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="2.0.0.0" processorArchitecture="*" name="LanPulse" type="win32"/>
  <description>LanPulse — Modern LAN IP Scanner</description>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
    </application>
  </compatibility>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="urn:schemas-microsoft-com:SMI/2016/WindowsSettings">PerMonitorV2,PerMonitor</dpiAwareness>
    </windowsSettings>
  </application>
</assembly>
"#;
    fs::write(&manifest_path, manifest).expect("failed to write LanPulse.manifest");

    // 3. Write RC script with Icon (ID 1), Manifest (RT_MANIFEST = 24), and VS_VERSION_INFO
    let ico_str = ico_path.to_string_lossy().replace('\\', "/");
    let manifest_str = manifest_path.to_string_lossy().replace('\\', "/");
    let rc_content = format!(
        r#"1 ICON "{ico}"
1 24 "{manifest}"

1 VERSIONINFO
FILEVERSION 2,0,0,0
PRODUCTVERSION 2,0,0,0
FILEFLAGSMASK 0x3fL
FILEFLAGS 0x0L
FILEOS 0x40004L
FILETYPE 0x1L
FILESUBTYPE 0x0L
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904b0"
    BEGIN
      VALUE "CompanyName", "LanPulse Project"
      VALUE "FileDescription", "LanPulse - Modern Single-File LAN IP Scanner"
      VALUE "FileVersion", "2.0.0.0"
      VALUE "InternalName", "LanPulse"
      VALUE "LegalCopyright", "Copyright (C) 2026 LanPulse Contributors"
      VALUE "OriginalFilename", "LanPulse.exe"
      VALUE "ProductName", "LanPulse"
      VALUE "ProductVersion", "2.0.0.0"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x409, 1200
  END
END
"#,
        ico = ico_str,
        manifest = manifest_str
    );
    fs::write(&rc_path, rc_content).expect("failed to write lanpulse.rc");

    // 4. Compile RC into COFF object using windres (cross-compile or MinGW)
    let windres_candidates = ["x86_64-w64-mingw32-windres", "windres"];
    for tool in windres_candidates {
        let status = Command::new(tool)
            .args([
                "-i",
                rc_path.to_str().unwrap(),
                "-o",
                res_path.to_str().unwrap(),
                "-O",
                "coff",
            ])
            .status();
        if let Ok(s) = status {
            if s.success() {
                println!("cargo:rustc-link-arg={}", res_path.display());
                return;
            }
        }
    }
    println!("cargo:warning=windres not found; skipping Windows icon/manifest/version embedding");
}

fn render_radar_rgba(size: usize) -> Vec<u8> {
    let mut rgba = vec![0u8; size * size * 4];
    let scale = size as f32 / 64.0;
    let cx = (size as f32 - 1.0) * 0.5;
    let cy = (size as f32 - 1.0) * 0.5;

    for y in 0..size {
        for x in 0..size {
            let dx = (x as f32 - cx) / scale;
            let dy = (y as f32 - cy) / scale;
            let dist = (dx * dx + dy * dy).sqrt();
            let idx = (y * size + x) * 4;

            let rx = dx.abs();
            let ry = dy.abs();
            let corner_r = 14.0f32;
            let half = 30.0f32;
            let qx = (rx - (half - corner_r)).max(0.0);
            let qy = (ry - (half - corner_r)).max(0.0);
            if (qx * qx + qy * qy).sqrt() > corner_r {
                continue;
            }

            let ring_w = if size <= 24 { 2.4 } else { 1.8 };
            let (r, g, b) = if (dist - 21.0).abs() <= ring_w {
                (14u8, 165u8, 233u8)
            } else if (dist - 12.5).abs() <= (ring_w - 0.2) {
                (56, 189, 248)
            } else if dist <= 5.2 {
                (16, 185, 129)
            } else if dist < 21.0 && dx > 0.0 && dy < 0.0 && (dx + dy).abs() < 4.2 {
                (16, 185, 129)
            } else {
                (15, 23, 42)
            };

            rgba[idx] = r;
            rgba[idx + 1] = g;
            rgba[idx + 2] = b;
            rgba[idx + 3] = 255;
        }
    }
    rgba
}

fn build_dib_entry(size: usize) -> Vec<u8> {
    let rgba = render_radar_rgba(size);
    let mask_row_bytes = ((size + 31) / 32) * 4;
    let image_size = (size * size * 4) + (mask_row_bytes * size);
    let mut dib = Vec::with_capacity(40 + image_size);

    // BITMAPINFOHEADER (40 bytes)
    dib.extend_from_slice(&40u32.to_le_bytes());
    dib.extend_from_slice(&(size as i32).to_le_bytes());
    dib.extend_from_slice(&((size * 2) as i32).to_le_bytes());
    dib.extend_from_slice(&1u16.to_le_bytes());
    dib.extend_from_slice(&32u16.to_le_bytes());
    dib.extend_from_slice(&0u32.to_le_bytes());
    dib.extend_from_slice(&(image_size as u32).to_le_bytes());
    dib.extend_from_slice(&0i32.to_le_bytes());
    dib.extend_from_slice(&0i32.to_le_bytes());
    dib.extend_from_slice(&0u32.to_le_bytes());
    dib.extend_from_slice(&0u32.to_le_bytes());

    for y in (0..size).rev() {
        for x in 0..size {
            let idx = (y * size + x) * 4;
            dib.push(rgba[idx + 2]);
            dib.push(rgba[idx + 1]);
            dib.push(rgba[idx]);
            dib.push(rgba[idx + 3]);
        }
    }

    for y in (0..size).rev() {
        let mut row = vec![0u8; mask_row_bytes];
        for x in 0..size {
            let a = rgba[(y * size + x) * 4 + 3];
            if a == 0 {
                row[x / 8] |= 1 << (7 - (x % 8));
            }
        }
        dib.extend_from_slice(&row);
    }

    dib
}

fn build_ico(sizes: &[usize]) -> Vec<u8> {
    let entries: Vec<(usize, Vec<u8>)> = sizes.iter().map(|&s| (s, build_dib_entry(s))).collect();
    let mut ico = Vec::new();
    ico.extend_from_slice(&0u16.to_le_bytes());
    ico.extend_from_slice(&1u16.to_le_bytes());
    ico.extend_from_slice(&(entries.len() as u16).to_le_bytes());

    let mut offset = 6 + entries.len() * 16;
    for (size, data) in &entries {
        let dim = if *size >= 256 { 0u8 } else { *size as u8 };
        ico.push(dim);
        ico.push(dim);
        ico.push(0);
        ico.push(0);
        ico.extend_from_slice(&1u16.to_le_bytes());
        ico.extend_from_slice(&32u16.to_le_bytes());
        ico.extend_from_slice(&(data.len() as u32).to_le_bytes());
        ico.extend_from_slice(&(offset as u32).to_le_bytes());
        offset += data.len();
    }
    for (_, data) in entries {
        ico.extend_from_slice(&data);
    }
    ico
}
