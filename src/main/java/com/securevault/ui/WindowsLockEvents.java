package com.securevault.ui;

import com.sun.jna.CallbackReference;
import com.sun.jna.Memory;
import com.sun.jna.Native;
import com.sun.jna.Pointer;
import com.sun.jna.WString;
import com.sun.jna.win32.StdCallLibrary;
import java.util.Locale;
import java.util.function.Consumer;

/** Recibe notificaciones de sesión y energía en una ventana Win32 oculta. */
final class WindowsLockEvents implements AutoCloseable {
    private static final int WM_CLOSE = 0x0010;
    private static final int WM_WTSSESSION_CHANGE = 0x02B1;
    private static final int WM_POWERBROADCAST = 0x0218;
    private static final int WTS_SESSION_LOCK = 7;
    private static final int WTS_SESSION_UNLOCK = 8;
    private static final int PBT_APMSUSPEND = 4;
    private static final int PBT_APMRESUMEAUTOMATIC = 18;
    private static final int GWLP_WNDPROC = -4;
    private static final int NOTIFY_FOR_THIS_SESSION = 0;

    private final Runnable onLock;
    private final Consumer<Throwable> onFailure;
    private volatile Pointer window;
    private volatile boolean closing;

    WindowsLockEvents(Runnable onLock, Consumer<Throwable> onFailure) {
        this.onLock = onLock;
        this.onFailure = onFailure;
    }

    void start() {
        if (!System.getProperty("os.name", "").toLowerCase(Locale.ROOT).startsWith("windows")) {
            return;
        }
        Thread worker = new Thread(this::listen, "windows-lock-events");
        worker.setDaemon(true);
        worker.start();
    }

    private void listen() {
        try {
            receiveMessages();
        } catch (RuntimeException | LinkageError e) {
            if (!closing) {
                onFailure.accept(e);
            }
        }
    }

    private void receiveMessages() {
        User32 user = User32.INSTANCE;
        WtsApi wts = WtsApi.INSTANCE;
        Pointer handle = user.CreateWindowExW(0, new WString("STATIC"), new WString("Secure Diary Session Events"),
                0, 0, 0, 0, 0, null, null, null, null);
        if (handle == null) {
            throw failure("crear la ventana de notificaciones");
        }
        Pointer[] previous = new Pointer[1];
        WindowProcedure procedure = (hwnd, message, wParam, lParam) -> {
            long event = Pointer.nativeValue(wParam);
            if ((message == WM_WTSSESSION_CHANGE && (event == WTS_SESSION_LOCK || event == WTS_SESSION_UNLOCK))
                    || (message == WM_POWERBROADCAST && (event == PBT_APMSUSPEND
                    || event == PBT_APMRESUMEAUTOMATIC))) {
                onLock.run();
            }
            if (message == WM_CLOSE) {
                user.PostQuitMessage(0);
                return null;
            }
            return user.CallWindowProcW(previous[0], hwnd, message, wParam, lParam);
        };
        boolean registered = false;
        try {
            previous[0] = user.SetWindowLongPtrW(handle, GWLP_WNDPROC,
                    CallbackReference.getFunctionPointer(procedure));
            if (previous[0] == null) {
                throw failure("configurar la ventana de notificaciones");
            }
            registered = wts.WTSRegisterSessionNotification(handle, NOTIFY_FOR_THIS_SESSION);
            if (!registered) {
                throw failure("registrar las notificaciones de sesión");
            }
            window = handle;
            // MSG incluye valores de tamaño puntero. El búfer cubre la estructura Win64.
            Memory message = new Memory(64);
            int result;
            while (!closing && (result = user.GetMessageW(message, null, 0, 0)) != 0) {
                if (result == -1) {
                    throw failure("recibir las notificaciones");
                }
                user.DispatchMessageW(message);
            }
        } finally {
            window = null;
            if (registered) {
                wts.WTSUnRegisterSessionNotification(handle);
            }
            if (previous[0] != null) {
                user.SetWindowLongPtrW(handle, GWLP_WNDPROC, previous[0]);
            }
            user.DestroyWindow(handle);
            java.lang.ref.Reference.reachabilityFence(procedure);
        }
    }

    private static IllegalStateException failure(String operation) {
        return new IllegalStateException("Windows no pudo " + operation + " (código "
                + Native.getLastError() + ").");
    }

    @Override
    public void close() {
        closing = true;
        Pointer handle = window;
        if (handle != null) {
            User32.INSTANCE.PostMessageW(handle, WM_CLOSE, null, null);
        }
    }

    public interface WindowProcedure extends StdCallLibrary.StdCallCallback {
        Pointer callback(Pointer hwnd, int message, Pointer wParam, Pointer lParam);
    }

    public interface User32 extends StdCallLibrary {
        User32 INSTANCE = Native.load("user32", User32.class);

        Pointer CreateWindowExW(int extendedStyle, WString windowClass, WString title, int style,
                int x, int y, int width, int height, Pointer parent, Pointer menu,
                Pointer instance, Pointer parameter);
        Pointer SetWindowLongPtrW(Pointer hwnd, int index, Pointer value);
        Pointer CallWindowProcW(Pointer previous, Pointer hwnd, int message, Pointer wParam, Pointer lParam);
        int GetMessageW(Pointer message, Pointer hwnd, int first, int last);
        Pointer DispatchMessageW(Pointer message);
        boolean PostMessageW(Pointer hwnd, int message, Pointer wParam, Pointer lParam);
        void PostQuitMessage(int exitCode);
        boolean DestroyWindow(Pointer hwnd);
    }

    public interface WtsApi extends StdCallLibrary {
        WtsApi INSTANCE = Native.load("wtsapi32", WtsApi.class);

        boolean WTSRegisterSessionNotification(Pointer hwnd, int flags);
        boolean WTSUnRegisterSessionNotification(Pointer hwnd);
    }
}
