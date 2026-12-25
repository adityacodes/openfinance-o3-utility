//go:build windows

package main

import (
	"fmt"
	"runtime"
	"syscall"
	"unsafe"
)

var (
	user32   = syscall.NewLazyDLL("user32.dll")
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	gdi32    = syscall.NewLazyDLL("gdi32.dll")

	procRegisterClassExW   = user32.NewProc("RegisterClassExW")
	procCreateWindowExW    = user32.NewProc("CreateWindowExW")
	procDefWindowProcW     = user32.NewProc("DefWindowProcW")
	procGetMessageW        = user32.NewProc("GetMessageW")
	procTranslateMessage   = user32.NewProc("TranslateMessage")
	procDispatchMessageW   = user32.NewProc("DispatchMessageW")
	procPostQuitMessage    = user32.NewProc("PostQuitMessage")
	procShowWindow         = user32.NewProc("ShowWindow")
	procUpdateWindow       = user32.NewProc("UpdateWindow")
	procSendMessageW       = user32.NewProc("SendMessageW")
	procLoadCursorW        = user32.NewProc("LoadCursorW")
	procAdjustWindowRectEx = user32.NewProc("AdjustWindowRectEx")
	procSetBkMode          = gdi32.NewProc("SetBkMode")
	procSetTextColor       = gdi32.NewProc("SetTextColor")
	procGetStockObject     = gdi32.NewProc("GetStockObject")
	procCreateFontW        = gdi32.NewProc("CreateFontW")
	procGetModuleHandleW   = kernel32.NewProc("GetModuleHandleW")
)

const (
	wsOverlapped  = 0x00000000
	wsCaption     = 0x00C00000
	wsSysMenu     = 0x00080000
	wsMinimizeBox = 0x00020000
	wsChild       = 0x40000000
	wsVisible     = 0x10000000

	esLeft     = 0x0000
	esReadOnly = 0x0800

	ssLeft   = 0x0000
	ssCenter = 0x0001

	wmCreate         = 0x0001
	wmDestroy        = 0x0002
	wmSetFont        = 0x0030
	wmCtlColorEdit   = 0x0133
	wmCtlColorStatic = 0x0138

	swShow          = 5
	idcArrow        = 32512
	colorWindowPlus = 6 // COLOR_WINDOW + 1
	whiteBrush      = 0
	transparent     = 1
	fwNormal        = 400
	fwBold          = 700
	defaultCharset  = 1
)

type wndClassExW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     syscall.Handle
	hIcon         syscall.Handle
	hCursor       syscall.Handle
	hbrBackground syscall.Handle
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       syscall.Handle
}

type point struct {
	x, y int32
}

type rect struct {
	left, top, right, bottom int32
}

type msg struct {
	hwnd    syscall.Handle
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      point
}

var (
	guiHost      string
	guiPort      int
	guiTitleFont uintptr
	guiBodyFont  uintptr
	guiWhite     uintptr
)

func utf16Ptr(s string) *uint16 {
	p, _ := syscall.UTF16PtrFromString(s)
	return p
}

func createFont(height int32, weight int32, face string) uintptr {
	h, _, _ := procCreateFontW.Call(
		uintptr(uint32(height)),
		0, 0, 0,
		uintptr(uint32(weight)),
		0, 0, 0,
		defaultCharset,
		0, 0, 0, 0,
		uintptr(unsafe.Pointer(utf16Ptr(face))),
	)
	return h
}

func createChild(parent syscall.Handle, class, text string, style uint32, x, y, w, h int32, font uintptr) {
	hwnd, _, _ := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(utf16Ptr(class))),
		uintptr(unsafe.Pointer(utf16Ptr(text))),
		uintptr(wsChild|wsVisible|style),
		uintptr(x), uintptr(y), uintptr(w), uintptr(h),
		uintptr(parent),
		0, 0, 0,
	)
	if font != 0 && hwnd != 0 {
		procSendMessageW.Call(hwnd, wmSetFont, font, 1)
	}
}

func wndProc(hwnd syscall.Handle, message uint32, wParam, lParam uintptr) uintptr {
	switch message {
	case wmCreate:
		guiTitleFont = createFont(-22, fwBold, "Segoe UI")
		guiBodyFont = createFont(-15, fwNormal, "Segoe UI")
		guiWhite, _, _ = procGetStockObject.Call(whiteBrush)

		const (
			padX    = 30
			contentW = 440
		)
		y := int32(30)

		createChild(hwnd, "STATIC", "O3 Utility Server", ssLeft, padX, y, contentW, 30, guiTitleFont)
		y += 38
		createChild(hwnd, "STATIC", fmt.Sprintf("Listening at http://%s:%d", guiHost, guiPort), ssLeft, padX, y, contentW, 22, guiBodyFont)
		y += 28
		createChild(hwnd, "EDIT", "GET /o3/v1.0/message-signature", esLeft|esReadOnly, padX, y, contentW, 22, guiBodyFont)
		y += 28
		createChild(hwnd, "EDIT", "GET /o3/v1.0/message-encryption", esLeft|esReadOnly, padX, y, contentW, 22, guiBodyFont)
		y += 28
		createChild(hwnd, "STATIC", "CBUAE Postman collection?", ssLeft, padX, y, contentW, 22, guiBodyFont)
		y += 26
		createChild(hwnd, "STATIC", fmt.Sprintf("Replace {{rs}} with http://localhost:%d in O3 Utils.", guiPort), ssLeft, padX, y, contentW, 22, guiBodyFont)

		createChild(hwnd, "STATIC", "Built with \u2764 by Aditya", ssCenter, padX, 270, contentW, 22, guiBodyFont)
		return 0

	case wmCtlColorStatic, wmCtlColorEdit:
		procSetBkMode.Call(wParam, transparent)
		procSetTextColor.Call(wParam, 0x001A1A1A)
		return guiWhite

	case wmDestroy:
		procPostQuitMessage.Call(0)
		return 0
	}

	ret, _, _ := procDefWindowProcW.Call(uintptr(hwnd), uintptr(message), wParam, lParam)
	return ret
}

func runGUI(host string, port int) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	guiHost = host
	guiPort = port

	hInst, _, _ := procGetModuleHandleW.Call(0)
	hCursor, _, _ := procLoadCursorW.Call(0, idcArrow)
	className := utf16Ptr("O3UtilityServerWindowClass")

	wc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		lpfnWndProc:   syscall.NewCallback(wndProc),
		hInstance:     syscall.Handle(hInst),
		hCursor:       syscall.Handle(hCursor),
		hbrBackground: syscall.Handle(colorWindowPlus),
		lpszClassName: className,
	}

	if atom, _, err := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); atom == 0 {
		return fmt.Errorf("RegisterClassExW failed: %v", err)
	}

	// Non-resizable, non-maximizable window with 500x320 client area.
	style := uint32(wsOverlapped | wsCaption | wsSysMenu | wsMinimizeBox)
	rc := rect{left: 0, top: 0, right: 500, bottom: 320}
	procAdjustWindowRectEx.Call(uintptr(unsafe.Pointer(&rc)), uintptr(style), 0, 0)

	const cwUseDefault = 0x80000000
	hwnd, _, err := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(utf16Ptr("O3 Utility Server"))),
		uintptr(style),
		cwUseDefault, cwUseDefault,
		uintptr(rc.right-rc.left),
		uintptr(rc.bottom-rc.top),
		0, 0, hInst, 0,
	)
	if hwnd == 0 {
		return fmt.Errorf("CreateWindowExW failed: %v", err)
	}

	procShowWindow.Call(hwnd, swShow)
	procUpdateWindow.Call(hwnd)

	var m msg
	for {
		r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			break
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}

	return nil
}
