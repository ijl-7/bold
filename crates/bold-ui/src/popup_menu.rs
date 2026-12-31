//! Modern, theme-adaptive native popup menu for Bold.
//!
//! Replaces Windows' legacy white `TrackPopupMenu` with a custom-painted,
//! hardware-rounded (`DWMWA_WINDOW_CORNER_PREFERENCE`) Win32 popup window that
//! floats cleanly ABOVE WebView2 surfaces and matches Bold's active theme,
//! dark/light polarity, and Arabic RTL / English LTR layout.

use crate::theme::Theme;
use crate::webview::MenuEntry;

#[cfg(target_os = "windows")]
use windows::Win32::Foundation::HWND;

#[cfg(not(target_os = "windows"))]
#[derive(Clone, Copy, Default)]
pub struct HWND(pub *mut core::ffi::c_void);

#[cfg(target_os = "windows")]
fn rgb(c: eframe::egui::Color32) -> u32 {
    (c.r() as u32) | ((c.g() as u32) << 8) | ((c.b() as u32) << 16)
}

#[cfg(target_os = "windows")]
fn blend(a: eframe::egui::Color32, b: eframe::egui::Color32, t: f32) -> eframe::egui::Color32 {
    let inv = 1.0 - t;
    eframe::egui::Color32::from_rgb(
        (a.r() as f32 * inv + b.r() as f32 * t).round() as u8,
        (a.g() as f32 * inv + b.g() as f32 * t).round() as u8,
        (a.b() as f32 * inv + b.b() as f32 * t).round() as u8,
    )
}

#[cfg(target_os = "windows")]
struct MenuState {
    entries: Vec<MenuEntry>,
    row_rects: Vec<(i32, i32)>, // (top, bottom) in client coords
    hovered: Option<usize>,
    chosen: Option<usize>,
    done: bool,
    rtl: bool,
    bg: u32,
    border: u32,
    hover_bg: u32,
    ink: u32,
    muted: u32,
    accent: u32,
    sep: u32,
    font: windows::Win32::Graphics::Gdi::HFONT,
    font_small: windows::Win32::Graphics::Gdi::HFONT,
}

#[cfg(target_os = "windows")]
fn apply_dwm_modern_style(hwnd: HWND, border_color: u32, dark: bool) {
    use windows::core::{s, w};
    use windows::Win32::Foundation::FreeLibrary;
    use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    unsafe {
        let Ok(lib) = LoadLibraryW(w!("dwmapi.dll")) else {
            return;
        };
        if let Some(proc) = GetProcAddress(lib, s!("DwmSetWindowAttribute")) {
            let set_attr: unsafe extern "system" fn(
                HWND,
                u32,
                *const core::ffi::c_void,
                u32,
            ) -> i32 = std::mem::transmute(proc);
            // DWMWA_USE_IMMERSIVE_DARK_MODE = 20
            let dark_val: i32 = if dark { 1 } else { 0 };
            let _ = set_attr(hwnd, 20, &dark_val as *const _ as _, 4);
            // DWMWA_WINDOW_CORNER_PREFERENCE = 33, DWMWCP_ROUND = 2
            let round_val: u32 = 2;
            let _ = set_attr(hwnd, 33, &round_val as *const _ as _, 4);
            // DWMWA_BORDER_COLOR = 34
            let _ = set_attr(hwnd, 34, &border_color as *const _ as _, 4);
        }
        let _ = FreeLibrary(lib);
    }
}

/// Shows a modern, theme-matched popup menu at the current mouse cursor
/// position, floating cleanly above WebView2. Returns the index of the clicked
/// `MenuEntry::Action`, or `None` if dismissed.
#[cfg(target_os = "windows")]
pub fn show_themed_popup_menu(
    parent: HWND,
    theme: Theme,
    rtl: bool,
    entries: &[MenuEntry],
) -> Option<usize> {
    use std::sync::Once;
    use windows::core::{w, PCWSTR};
    use windows::Win32::Foundation::{LPARAM, LRESULT, POINT, RECT, WPARAM};
    use windows::Win32::Graphics::Gdi::{
        BeginPaint, CreateFontW, CreatePen, CreateSolidBrush, DeleteObject, DrawTextW, EndPaint,
        FillRect, GetMonitorInfoW, InvalidateRect, MonitorFromPoint, RoundRect, SelectObject,
        SetBkMode, SetTextColor, CLEARTYPE_QUALITY, CLIP_DEFAULT_PRECIS, DEFAULT_CHARSET,
        DEFAULT_PITCH, DT_LEFT, DT_RIGHT, DT_SINGLELINE, DT_VCENTER, FF_SWISS, MONITORINFO,
        MONITOR_DEFAULTTONEAREST, OUT_DEFAULT_PRECIS, PAINTSTRUCT, PS_SOLID, TRANSPARENT,
    };
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        TrackMouseEvent, TME_LEAVE, TRACKMOUSEEVENT, VK_DOWN, VK_ESCAPE, VK_RETURN, VK_UP,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetClientRect,
        GetCursorPos, GetMessageW, GetWindowLongPtrW, LoadCursorW, PostMessageW, RegisterClassW,
        SetForegroundWindow, SetWindowLongPtrW, ShowWindow, TranslateMessage, CS_DROPSHADOW,
        CS_HREDRAW, CS_VREDRAW, GWLP_USERDATA, IDC_ARROW, MSG, SW_SHOW, WM_ACTIVATE, WM_KEYDOWN,
        WM_LBUTTONUP, WM_MOUSEMOVE, WM_NULL, WM_PAINT, WNDCLASSW, WS_CLIPSIBLINGS,
        WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_POPUP,
    };
    const WM_MOUSELEAVE: u32 = 0x02A3;

    if entries.is_empty() || parent.0.is_null() {
        return None;
    }

    const PAD_Y: i32 = 8;
    const PAD_X: i32 = 8;
    const ROW_H: i32 = 34;
    const HDR_H: i32 = 26;
    const SEP_H: i32 = 11;

    let mut row_rects = Vec::with_capacity(entries.len());
    let mut y = PAD_Y;
    let mut max_chars = 18usize;
    for e in entries {
        match e {
            MenuEntry::Action(t) => {
                max_chars = max_chars.max(t.chars().count() + 6);
                row_rects.push((y, y + ROW_H));
                y += ROW_H;
            }
            MenuEntry::Disabled(t) => {
                max_chars = max_chars.max(t.chars().count() + 2);
                row_rects.push((y, y + HDR_H));
                y += HDR_H;
            }
            MenuEntry::Separator => {
                row_rects.push((y, y + SEP_H));
                y += SEP_H;
            }
        }
    }
    let menu_h = y + PAD_Y;
    let menu_w = ((max_chars as i32 * 8) + 48).clamp(220, 320);

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut MenuState;
        if ptr.is_null() {
            return DefWindowProcW(hwnd, msg, wparam, lparam);
        }
        let st = &mut *ptr;
        match msg {
            WM_PAINT => {
                let mut ps = PAINTSTRUCT::default();
                let hdc = BeginPaint(hwnd, &mut ps);
                let mut cr = RECT::default();
                let _ = GetClientRect(hwnd, &mut cr);

                let bg_brush = CreateSolidBrush(windows::Win32::Foundation::COLORREF(st.bg));
                let _ = FillRect(hdc, &cr, bg_brush);
                let _ = DeleteObject(bg_brush.into());

                // Quiet inner hairline border
                let b_pen = CreatePen(PS_SOLID, 1, windows::Win32::Foundation::COLORREF(st.border));
                let old_pen = SelectObject(hdc, b_pen.into());
                let old_brush = SelectObject(
                    hdc,
                    windows::Win32::Graphics::Gdi::GetStockObject(
                        windows::Win32::Graphics::Gdi::NULL_BRUSH,
                    ),
                );
                let _ = windows::Win32::Graphics::Gdi::Rectangle(
                    hdc,
                    cr.left,
                    cr.top,
                    cr.right,
                    cr.bottom,
                );
                SelectObject(hdc, old_brush);
                SelectObject(hdc, old_pen);
                let _ = DeleteObject(b_pen.into());

                SetBkMode(hdc, TRANSPARENT);
                let old_font = SelectObject(hdc, st.font.into());

                for (idx, entry) in st.entries.iter().enumerate() {
                    let (top, bot) = st.row_rects[idx];
                    match entry {
                        MenuEntry::Separator => {
                            let sep_y = (top + bot) / 2;
                            let sep_rc = RECT {
                                left: PAD_X + 8,
                                top: sep_y,
                                right: cr.right - PAD_X - 8,
                                bottom: sep_y + 1,
                            };
                            let sb = CreateSolidBrush(windows::Win32::Foundation::COLORREF(st.sep));
                            let _ = FillRect(hdc, &sep_rc, sb);
                            let _ = DeleteObject(sb.into());
                        }
                        MenuEntry::Disabled(text) => {
                            SelectObject(hdc, st.font_small.into());
                            SetTextColor(hdc, windows::Win32::Foundation::COLORREF(st.muted));
                            let mut wide: Vec<u16> = text.encode_utf16().collect();
                            let mut tr = RECT {
                                left: PAD_X + 12,
                                top,
                                right: cr.right - PAD_X - 12,
                                bottom: bot,
                            };
                            let align = if st.rtl { DT_RIGHT } else { DT_LEFT };
                            let _ = DrawTextW(
                                hdc,
                                &mut wide,
                                &mut tr,
                                align | DT_VCENTER | DT_SINGLELINE,
                            );
                            SelectObject(hdc, st.font.into());
                        }
                        MenuEntry::Action(text) => {
                            let is_hov = st.hovered == Some(idx);
                            if is_hov {
                                let hb = CreateSolidBrush(
                                    windows::Win32::Foundation::COLORREF(st.hover_bg),
                                );
                                let hp = CreatePen(
                                    PS_SOLID,
                                    1,
                                    windows::Win32::Foundation::COLORREF(st.hover_bg),
                                );
                                let op = SelectObject(hdc, hp.into());
                                let ob = SelectObject(hdc, hb.into());
                                let _ = RoundRect(
                                    hdc,
                                    PAD_X,
                                    top + 1,
                                    cr.right - PAD_X,
                                    bot - 1,
                                    10,
                                    10,
                                );
                                SelectObject(hdc, ob);
                                SelectObject(hdc, op);
                                let _ = DeleteObject(hb.into());
                                let _ = DeleteObject(hp.into());
                            }

                            let (label, shortcut) = match text.split_once('\t') {
                                Some((l, s)) => (l, Some(s)),
                                None => (text.as_str(), None),
                            };
                            let is_checked = label.starts_with("✓ ") || label.starts_with("• ");
                            SetTextColor(
                                hdc,
                                windows::Win32::Foundation::COLORREF(if is_checked {
                                    st.accent
                                } else {
                                    st.ink
                                }),
                            );
                            let mut wide_l: Vec<u16> = label.encode_utf16().collect();
                            let mut tr = RECT {
                                left: PAD_X + 12,
                                top,
                                right: cr.right - PAD_X - 12,
                                bottom: bot,
                            };
                            let main_align = if st.rtl { DT_RIGHT } else { DT_LEFT };
                            let _ = DrawTextW(
                                hdc,
                                &mut wide_l,
                                &mut tr,
                                main_align | DT_VCENTER | DT_SINGLELINE,
                            );

                            if let Some(sc) = shortcut {
                                SelectObject(hdc, st.font_small.into());
                                SetTextColor(hdc, windows::Win32::Foundation::COLORREF(st.muted));
                                let mut wide_s: Vec<u16> = sc.encode_utf16().collect();
                                let mut sr = RECT {
                                    left: PAD_X + 12,
                                    top,
                                    right: cr.right - PAD_X - 12,
                                    bottom: bot,
                                };
                                let sc_align = if st.rtl { DT_LEFT } else { DT_RIGHT };
                                let _ = DrawTextW(
                                    hdc,
                                    &mut wide_s,
                                    &mut sr,
                                    sc_align | DT_VCENTER | DT_SINGLELINE,
                                );
                                SelectObject(hdc, st.font.into());
                            }
                        }
                    }
                }
                SelectObject(hdc, old_font);
                let _ = EndPaint(hwnd, &ps);
                LRESULT(0)
            }
            WM_MOUSEMOVE => {
                let my = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
                let mut tme = TRACKMOUSEEVENT {
                    cbSize: std::mem::size_of::<TRACKMOUSEEVENT>() as u32,
                    dwFlags: TME_LEAVE,
                    hwndTrack: hwnd,
                    dwHoverTime: 0,
                };
                let _ = TrackMouseEvent(&mut tme);
                let new_hov = st.row_rects.iter().enumerate().find_map(|(i, &(t, b))| {
                    if my >= t && my < b && matches!(st.entries[i], MenuEntry::Action(_)) {
                        Some(i)
                    } else {
                        None
                    }
                });
                if new_hov != st.hovered {
                    st.hovered = new_hov;
                    let _ = InvalidateRect(Some(hwnd), None, false);
                }
                LRESULT(0)
            }
            WM_MOUSELEAVE => {
                if st.hovered.is_some() {
                    st.hovered = None;
                    let _ = InvalidateRect(Some(hwnd), None, false);
                }
                LRESULT(0)
            }
            WM_LBUTTONUP => {
                let my = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
                let hit = st.row_rects.iter().enumerate().find_map(|(i, &(t, b))| {
                    if my >= t && my < b && matches!(st.entries[i], MenuEntry::Action(_)) {
                        Some(i)
                    } else {
                        None
                    }
                });
                st.chosen = hit;
                st.done = true;
                LRESULT(0)
            }
            WM_KEYDOWN => {
                let vk = wparam.0 as u16;
                if vk == VK_ESCAPE.0 {
                    st.chosen = None;
                    st.done = true;
                } else if vk == VK_RETURN.0 {
                    st.chosen = st.hovered;
                    st.done = true;
                } else if vk == VK_DOWN.0 || vk == VK_UP.0 {
                    let action_indices: Vec<usize> = st
                        .entries
                        .iter()
                        .enumerate()
                        .filter_map(|(i, e)| matches!(e, MenuEntry::Action(_)).then_some(i))
                        .collect();
                    if !action_indices.is_empty() {
                        let next = match st.hovered.and_then(|h| action_indices.iter().position(|&x| x == h)) {
                            Some(pos) if vk == VK_DOWN.0 => action_indices[(pos + 1) % action_indices.len()],
                            Some(pos) => action_indices[(pos + action_indices.len() - 1) % action_indices.len()],
                            None => action_indices[0],
                        };
                        st.hovered = Some(next);
                        let _ = InvalidateRect(Some(hwnd), None, false);
                    }
                }
                LRESULT(0)
            }
            WM_ACTIVATE => {
                // WA_INACTIVE == 0 -> user clicked outside the popup menu
                if (wparam.0 & 0xFFFF) == 0 {
                    st.done = true;
                }
                LRESULT(0)
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }

    unsafe {
        static REG: Once = Once::new();
        let hinst = GetModuleHandleW(PCWSTR::null()).unwrap_or_default();
        let cls_name = w!("BoldModernPopupMenu");
        REG.call_once(|| {
            let wc = WNDCLASSW {
                style: CS_HREDRAW | CS_VREDRAW | CS_DROPSHADOW,
                lpfnWndProc: Some(wnd_proc),
                hInstance: hinst.into(),
                hCursor: LoadCursorW(None, IDC_ARROW).unwrap_or_default(),
                lpszClassName: cls_name,
                ..Default::default()
            };
            let _ = RegisterClassW(&wc);
        });

        let mut pt = POINT::default();
        if GetCursorPos(&mut pt).is_err() {
            return None;
        }
        // Clamp popup position to the current monitor's work area
        let mon = MonitorFromPoint(pt, MONITOR_DEFAULTTONEAREST);
        let mut mi = MONITORINFO {
            cbSize: std::mem::size_of::<MONITORINFO>() as u32,
            ..Default::default()
        };
        let mut x = pt.x;
        let mut y = pt.y + 4;
        if GetMonitorInfoW(mon, &mut mi).as_bool() {
            let wa = mi.rcWork;
            if x + menu_w > wa.right - 8 {
                x = (pt.x - menu_w).max(wa.left + 8);
            }
            if y + menu_h > wa.bottom - 8 {
                y = (pt.y - menu_h - 4).max(wa.top + 8);
            }
        }

        let dark = theme.is_dark();
        let card = theme.card();
        let hover = if dark {
            blend(card, theme.accent(), 0.18)
        } else {
            blend(card, theme.accent(), 0.12)
        };
        let border_col = rgb(theme.border());
        let font = CreateFontW(
            -15,
            0,
            0,
            0,
            500,
            0,
            0,
            0,
            DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS,
            CLIP_DEFAULT_PRECIS,
            CLEARTYPE_QUALITY,
            (DEFAULT_PITCH.0 | FF_SWISS.0) as u32,
            w!("Segoe UI"),
        );
        let font_small = CreateFontW(
            -12,
            0,
            0,
            0,
            400,
            0,
            0,
            0,
            DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS,
            CLIP_DEFAULT_PRECIS,
            CLEARTYPE_QUALITY,
            (DEFAULT_PITCH.0 | FF_SWISS.0) as u32,
            w!("Segoe UI"),
        );

        let mut state = Box::new(MenuState {
            entries: entries.to_vec(),
            row_rects,
            hovered: None,
            chosen: None,
            done: false,
            rtl,
            bg: rgb(card),
            border: border_col,
            hover_bg: rgb(hover),
            ink: rgb(theme.ink()),
            muted: rgb(theme.muted()),
            accent: rgb(theme.accent()),
            sep: border_col,
            font,
            font_small,
        });

        let Ok(hwnd) = CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_TOOLWINDOW,
            cls_name,
            PCWSTR::null(),
            WS_POPUP | WS_CLIPSIBLINGS,
            x,
            y,
            menu_w,
            menu_h,
            Some(parent),
            None,
            Some(hinst.into()),
            None,
        ) else {
            let _ = DeleteObject(font.into());
            let _ = DeleteObject(font_small.into());
            return None;
        };

        SetWindowLongPtrW(hwnd, GWLP_USERDATA, (&mut *state as *mut MenuState) as isize);
        apply_dwm_modern_style(hwnd, border_col, dark);
        let _ = ShowWindow(hwnd, SW_SHOW);
        let _ = SetForegroundWindow(hwnd);

        let mut msg = MSG::default();
        while !state.done && GetMessageW(&mut msg, None, 0, 0).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        let result = state.chosen;
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        let _ = DestroyWindow(hwnd);
        let _ = DeleteObject(font.into());
        let _ = DeleteObject(font_small.into());
        let _ = PostMessageW(Some(parent), WM_NULL, WPARAM(0), LPARAM(0));
        result
    }
}

#[cfg(not(target_os = "windows"))]
pub fn show_themed_popup_menu(
    _parent: HWND,
    _theme: Theme,
    _rtl: bool,
    _entries: &[MenuEntry],
) -> Option<usize> {
    None
}
