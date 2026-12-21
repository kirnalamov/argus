//! The clipboard of Windows. The window library is built without one, so what egui
//! copies goes here at the end of each frame, and Ctrl+V reads from here.

use eframe::egui::{self, Event, Key, OutputCommand, RawInput};

/// Puts what the frame copied on the clipboard. Call it after the frame is drawn.
pub fn serve(ctx: &egui::Context) {
    let copied: Vec<String> = ctx.output(|output| {
        output
            .commands
            .iter()
            .filter_map(|command| match command {
                OutputCommand::CopyText(text) => Some(text.clone()),
                _ => None,
            })
            .collect()
    });
    for text in copied {
        if !imp::copy(&text) {
            log::warn!("{}", t!("could not copy to the clipboard"));
        }
    }
}

/// Turns Ctrl+V and Shift+Insert into the text on the clipboard.
pub fn add_paste(input: &mut RawInput) {
    if input
        .events
        .iter()
        .any(|event| matches!(event, Event::Paste(_)))
    {
        return;
    }
    let pasting = input.events.iter().any(|event| {
        matches!(event, Event::Key { key, pressed: true, modifiers, .. }
            if (*key == Key::V && modifiers.command && !modifiers.shift && !modifiers.alt)
                || (*key == Key::Insert && modifiers.shift))
    });
    if pasting && let Some(text) = imp::paste() {
        input.events.push(Event::Paste(text));
    }
}

#[cfg(windows)]
mod imp {
    use std::ptr::null_mut;
    use std::time::Duration;

    use windows_sys::Win32::Foundation::GlobalFree;
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, GetClipboardData, IsClipboardFormatAvailable,
        OpenClipboard, SetClipboardData,
    };
    use windows_sys::Win32::System::Memory::{
        GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock,
    };
    use windows_sys::Win32::System::Ole::CF_UNICODETEXT;

    /// The clipboard, open until dropped.
    struct Open;

    impl Open {
        /// Another program may hold it for a moment.
        fn new() -> Option<Self> {
            for _ in 0..10 {
                // SAFETY: no window is needed to own the clipboard.
                if unsafe { OpenClipboard(null_mut()) } != 0 {
                    return Some(Self);
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            None
        }
    }

    impl Drop for Open {
        fn drop(&mut self) {
            // SAFETY: opened by `new`.
            unsafe { CloseClipboard() };
        }
    }

    pub fn copy(text: &str) -> bool {
        let wide: Vec<u16> = text.encode_utf16().chain([0]).collect();
        let Some(_open) = Open::new() else {
            return false;
        };
        // SAFETY: the clipboard is open; the memory is filled within its size, and
        // once handed over it belongs to the system.
        unsafe {
            EmptyClipboard();
            let memory = GlobalAlloc(GMEM_MOVEABLE, wide.len() * 2);
            if memory.is_null() {
                return false;
            }
            let target = GlobalLock(memory).cast::<u16>();
            if target.is_null() {
                GlobalFree(memory);
                return false;
            }
            std::ptr::copy_nonoverlapping(wide.as_ptr(), target, wide.len());
            GlobalUnlock(memory);
            if SetClipboardData(u32::from(CF_UNICODETEXT), memory).is_null() {
                GlobalFree(memory);
                return false;
            }
        }
        true
    }

    pub fn paste() -> Option<String> {
        // SAFETY: no preconditions.
        if unsafe { IsClipboardFormatAvailable(u32::from(CF_UNICODETEXT)) } == 0 {
            return None;
        }
        let _open = Open::new()?;
        // SAFETY: the clipboard is open, and the text is read within the size of its
        // memory, which the clipboard keeps until it is closed.
        unsafe {
            let memory = GetClipboardData(u32::from(CF_UNICODETEXT));
            if memory.is_null() {
                return None;
            }
            let data = GlobalLock(memory).cast::<u16>().cast_const();
            if data.is_null() {
                return None;
            }
            let all = std::slice::from_raw_parts(data, GlobalSize(memory) / 2);
            let end = all.iter().position(|&c| c == 0).unwrap_or(all.len());
            let text = String::from_utf16_lossy(&all[..end]);
            GlobalUnlock(memory);
            Some(text)
        }
    }
}

#[cfg(not(windows))]
mod imp {
    pub fn copy(_: &str) -> bool {
        false
    }

    pub fn paste() -> Option<String> {
        None
    }
}
