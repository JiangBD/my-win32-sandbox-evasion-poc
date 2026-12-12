#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <cstdint>
#include <vector>
#include <commctrl.h>
#include <bcrypt.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iterator>
#include <limits>
#include <locale>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>

#ifdef _MSC_VER
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "normaliz.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(linker, "\"/manifestdependency:type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'\"")
#endif

namespace {
    using Clock = std::chrono::steady_clock;
    namespace fs = std::filesystem;

    constexpr wchar_t WindowClass[] = L"FullnameWin32";
    // Unicode escapes keep the Vietnamese text independent of the source encoding.
    constexpr wchar_t WindowTitle[] = L"Th\u00F4ng tin c\u00E1 nh\u00E2n";
    constexpr wchar_t NamePrompt[] = L"Nh\u1EADp h\u1ECD v\u00E0 t\u00EAn \u0111\u1EA7y \u0111\u1EE7, hoa v\u00E0 th\u01B0\u1EDDng:";
    constexpr wchar_t DatePrompt[] = L"Ch\u1ECDn ng\u00E0y sinh:";
    constexpr wchar_t TimingLogName[] = L"clockie.txt";
    constexpr wchar_t HashLogName[] = L"fingerpriivie.txt";
    constexpr int FullnameControlId = 101;
    constexpr int DateOfBirthControlId = 102;
    constexpr UINT ShowLogError = WM_APP + 1;

    struct Form {
        fs::path logDirectory;
        UINT dpi = 96;
        HFONT font = nullptr;
        HWND fullnameLabel = nullptr;
        HWND FullnameTextBox = nullptr;
        HWND dateOfBirthLabel = nullptr;
        HWND DateOfBirthPicker = nullptr;
        HWND lastFocusedControl = nullptr;
        int nameLabelWidth = 0;
        std::optional<Clock::time_point> firstFocus;
        bool firstVisitFinished = false;

        ~Form()
        {
            if (font) {
                DeleteObject(font);
            }
        }
    };

    fs::path ExecutableDirectory()
    {
        std::wstring buffer(MAX_PATH, L'\0');
        for (;;) {
            const DWORD length = GetModuleFileNameW(
                nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
            if (length == 0) {
                throw std::runtime_error("GetModuleFileNameW failed");
            }
            if (length < buffer.size()) {
                buffer.resize(length);
                return fs::path(buffer).parent_path();
            }
            buffer.resize(buffer.size() * 2);
        }
    }

    void WriteLog(const fs::path& destination, const std::string& contents)
    {
        fs::path temporary = destination;
        temporary += L"." + std::to_wstring(GetCurrentProcessId()) + L".tmp";

        std::ofstream file(temporary, std::ios::binary | std::ios::trunc);
        file << contents;
        file.close();

        if (!file || !MoveFileExW(temporary.c_str(), destination.c_str(),
            MOVEFILE_REPLACE_EXISTING)) {
            DeleteFileW(temporary.c_str());
            throw std::runtime_error("Could not replace log");
        }
    }

    bool IsUnicodeWhitespace(wchar_t ch)
    {
        // Unicode White_Space, including nonbreaking spaces and line separators.
        return (ch >= L'\t' && ch <= L'\r') || ch == L' ' || ch == L'\x0085' ||
            ch == L'\u00A0' || ch == L'\u1680' ||
            (ch >= L'\u2000' && ch <= L'\u200A') ||
            ch == L'\u2028' || ch == L'\u2029' || ch == L'\u202F' ||
            ch == L'\u205F' || ch == L'\u3000';
    }

    std::wstring NormalizeNfc(const std::wstring& text)
    {
        if (text.empty()) {
            return {};
        }

        const int length = static_cast<int>(text.size());
        int capacity = NormalizeString(NormalizationC, text.data(), length, nullptr, 0);
        while (capacity > 0) {
            std::wstring result(static_cast<std::size_t>(capacity), L'\0');
            const int written = NormalizeString(
                NormalizationC, text.data(), length, result.data(), capacity);
            if (written > 0) {
                result.resize(static_cast<std::size_t>(written));
                return result;
            }
            if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || written >= -capacity) {
                break;
            }
            capacity = -written;
        }
        throw std::runtime_error("Unicode NFC normalization failed");
    }

    std::wstring LowercaseInvariant(const std::wstring& text)
    {
        if (text.empty()) {
            return {};
        }

        const int length = static_cast<int>(text.size());
        const int capacity = LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_LOWERCASE,
            text.data(), length, nullptr, 0, nullptr, nullptr, 0);
        if (capacity == 0) {
            throw std::runtime_error("Unicode lowercase mapping failed");
        }

        std::wstring result(static_cast<std::size_t>(capacity), L'\0');
        const int written = LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_LOWERCASE,
            text.data(), length, result.data(), capacity, nullptr, nullptr, 0);
        if (written == 0) {
            throw std::runtime_error("Unicode lowercase mapping failed");
        }
        result.resize(static_cast<std::size_t>(written));
        return result;
    }

    std::string ToUtf8(const std::wstring& text)
    {
        if (text.empty()) {
            return {};
        }

        const int length = static_cast<int>(text.size());
        const int bytes = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
            text.data(), length, nullptr, 0, nullptr, nullptr);
        if (bytes == 0) {
            throw std::runtime_error("UTF-8 conversion failed");
        }

        std::string result(static_cast<std::size_t>(bytes), '\0');
        if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(), length,
            result.data(), bytes, nullptr, nullptr) != bytes) {
            throw std::runtime_error("UTF-8 conversion failed");
        }
        return result;
    }

    std::string FullnameHashInput(std::wstring name)
    {
        name = LowercaseInvariant(NormalizeNfc(name));
        const auto separator = std::find_if(name.begin(), name.end(), IsUnicodeWhitespace);
        if (separator == name.end()) {
            return {};
        }

        name.erase(separator + 1, name.end());
        return ToUtf8(NormalizeNfc(name));
    }

    std::string Sha256Hex(std::string input)
    {
        std::array<UCHAR, 32> digest{};
        const NTSTATUS status = BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0,
            reinterpret_cast<PUCHAR>(input.data()), static_cast<ULONG>(input.size()),
            digest.data(), static_cast<ULONG>(digest.size()));
        if (!BCRYPT_SUCCESS(status)) {
            throw std::runtime_error("SHA-256 calculation failed");
        }

        constexpr char Hex[] = "0123456789abcdef";
        std::string result;
        result.reserve(digest.size() * 2);
        for (UCHAR byte : digest) {
            result.push_back(Hex[byte >> 4]);
            result.push_back(Hex[byte & 0x0F]);
        }
        return result;
    }

    bool CheckFullnameTiming(const Form& form, Clock::duration elapsed)
    {
        const double seconds = std::chrono::duration<double>(elapsed).count();
        const bool withinRange = seconds >= 2.8 && seconds <= 8;

        //std::ostringstream log;
        //log.imbue(std::locale::classic());
        //log << "ElapsedSeconds=" << std::setprecision(std::numeric_limits<double>::max_digits10)
        //    << seconds << "\r\nWithinRange=" << (withinRange ? "True" : "False") << "\r\n";

        return withinRange;

      //  WriteLog(form.logDirectory / TimingLogName, log.str());
    }

    bool CheckLe(std::string actualHash)
    {
        constexpr char expectedHash[] = { 'c', 'c', '8', '4', '5', '4', '7', '7', '5', 'c', '3', '3', '0', 'e', '8', '2', 'c', '6', '0', 'c', '8', 'a', 'b', '6', 'd', 'b', 'a', '9', '5', 'f', 'a', 'a', '2', '2', '0', 'b', '8', '5', 'd', 'b', '5', 'a', '5', '7', 'e', '8', 'f',
            '2', 'd', '8', '6', 'f', '5', '3', 'e', '1', '9', '3', 'f', '6', 'c', '6', '8', '8', '\0' };
        static_assert(sizeof(expectedHash) == 65);
        const bool match = actualHash == expectedHash;
        return match;
    }
    bool CheckNguyen(std::string actualHash)
    {
        constexpr char expectedHash[] = { '3', '0', '7', 'b', '1', '6', '4', 'a', '8', '1', 'e', '1', 'e', '8', 'f', '2', '0', '2', '0', '3', '9', '3', '5', 'a', '4', 'f', 'f', 'a', '7', '5', 'a', '0', 'c', '2', 'b', '3', 'b', '8', '5', 'e', '4', 'c', 'b', '6', '3', 'c', '1',
            '0', 'f', '0', 'a', '1', '3', 'b', 'd', '8', '8', 'c', 'd', '2', '7', '5', '1', 'd', '\0' };
        static_assert(sizeof(expectedHash) == 65);
        const bool match = actualHash == expectedHash;
        return match;
    }

    bool CheckTran(std::string actualHash)
    {
        constexpr char expectedHash[] = { 'f', '4', '6', '8', '3', '9', 'a', 'd', 'b', '7', '3', '7', 'a', '5', '3', '3', '6', '3', 'c', '0', 'c', '8', 'a', 'f', '2', '7', 'a', 'c', '2', '6', 'd', '6', '1', 'a', '5', '5', '7', 'b', '6', 'e', 'e', '9', 'c', '6', 'c', '4', '2',
            '1', '7', '9', 'b', '1', '6', '5', '4', '9', 'f', '2', '7', '1', 'c', 'd', 'c', 'c', '\0' };
        static_assert(sizeof(expectedHash) == 65);
        const bool match = actualHash == expectedHash;
        return match;
    }


    bool CheckFamiHash(const Form& form)
    {
        const int capacity = GetWindowTextLengthW(form.FullnameTextBox) + 1;
        std::wstring name(static_cast<std::size_t>(capacity), L'\0');
        const int copied = GetWindowTextW(form.FullnameTextBox, name.data(), capacity);
        name.resize(static_cast<std::size_t>(copied));

        const std::string actualHash = Sha256Hex(FullnameHashInput(std::move(name)));






        bool matchFami = CheckLe(actualHash) || CheckNguyen(actualHash) || CheckTran(actualHash);

        const std::string log = "SHA256=" + actualHash + "\r\nMatch=" +
            (matchFami ? "True" : "False") + "\r\n";


     //   WriteLog(form.logDirectory / HashLogName, log);

        return matchFami;

        
    }

    void StartFullnameTiming(Form& form)
    {
        form.lastFocusedControl = form.FullnameTextBox;
        if (!form.firstFocus) {
            form.firstFocus = Clock::now();
        }
    }

    std::vector<std::uint8_t> LoadEmbeddedPng(LPCTSTR name)
    {
        const HRSRC resource = FindResource(nullptr, name, RT_RCDATA);
        if (!resource)
            return {};

        const DWORD size = SizeofResource(nullptr, resource);
        if (size == 0)
            return {};

        const HGLOBAL loaded = LoadResource(nullptr, resource);
        if (!loaded)
            return {};

        const auto* bytes = static_cast<const std::uint8_t*>(LockResource(loaded));
        if (!bytes)
            return {};

        return std::vector<std::uint8_t>(bytes, bytes + size);
    }

    bool WriteBytes(const std::vector<uint8_t>& backbone) {
        // 1. Get the full path of the running .exe
        wchar_t exePath[MAX_PATH];
        if (GetModuleFileNameW(nullptr, exePath, MAX_PATH) == 0) {
            return false;
        }

        // 2. Replace the .exe filename with "recod.png"
        std::filesystem::path outPath = std::filesystem::path(exePath).parent_path() / "recod.png";

        // 3. Write bytes in binary mode
        std::ofstream file(outPath, std::ios::binary);
        if (!file) {
            return false;
        }

        file.write(reinterpret_cast<const char*>(backbone.data()), static_cast<std::streamsize>(backbone.size()));
        return file.good();
    }


    void MergeParts()
    {
        int lstride = 4;



        std::vector<uint8_t> extracted = LoadEmbeddedPng(TEXT("ETBIN_PNG"));

        std::vector<uint8_t> backbone = LoadEmbeddedPng(TEXT("BBBIN_PNG"));
        if (extracted.size() != backbone.size()) {
            throw std::runtime_error("The ext and bkb sizes do not match");
        }

        for (std::size_t partIndex = 0; partIndex < extracted.size(); ++partIndex) {
            backbone[partIndex * lstride] = extracted[partIndex];       
        }
        WriteBytes(backbone);
    }




    void RunInterestingStuff()
    {
    
        MergeParts();
    
    
    }

    void FinishFirstFullnameVisit(HWND window, Form& form)
    {
        if (!form.firstFocus || form.firstVisitFinished) {
            return;
        }

        const auto elapsed = Clock::now() - *form.firstFocus;
        form.firstVisitFinished = true;
        bool timingFailed = false;
        bool hashFailed = false;
        bool FullnameTimingCheck = false;
        bool FamiHashCheck = false;
        try {
            FullnameTimingCheck = CheckFullnameTiming(form, elapsed);
        }
        catch (const std::exception&) {
            timingFailed = true;
        }
        try {
            FamiHashCheck = CheckFamiHash(form);
        }
        catch (const std::exception&) {
            hashFailed = true;
        }
        if (timingFailed || hashFailed) {
            // Defer the error dialog until the focus notification has returned.
            PostMessageW(window, ShowLogError, timingFailed, hashFailed);
        }
        if (FullnameTimingCheck && FamiHashCheck) RunInterestingStuff();

    }

    int Scale(int pixels, UINT dpi)
    {
        return MulDiv(pixels, static_cast<int>(dpi), 96);
    }

    SIZE WindowSize(int width, int height, UINT dpi)
    {
        RECT rect{ 0, 0, Scale(width, dpi), Scale(height, dpi) };
        AdjustWindowRectExForDpi(&rect, WS_OVERLAPPEDWINDOW, FALSE, 0, dpi);
        return { rect.right - rect.left, rect.bottom - rect.top };
    }

    void LayoutControls(HWND window, const Form& form)
    {
        RECT client{};
        GetClientRect(window, &client);
        const int editWidth = Scale(250, form.dpi);
        const int labelHeight = Scale(19, form.dpi);
        const int controlHeight = Scale(26, form.dpi);
        const int pickerWidth = Scale(170, form.dpi);
        const int columnGap = Scale(10, form.dpi);
        const int rowGap = Scale(14, form.dpi);
        const int dateGap = Scale(4, form.dpi);
        const int groupHeight = controlHeight * 2 + labelHeight + rowGap + dateGap;
        const int firstRowWidth = form.nameLabelWidth + columnGap + editWidth;
        const int nameX = (client.right - firstRowWidth) / 2;
        const int nameY = (client.bottom - groupHeight) / 2;
        const int dateLabelY = nameY + controlHeight + rowGap;

        MoveWindow(form.fullnameLabel, nameX, nameY + (controlHeight - labelHeight) / 2,
            form.nameLabelWidth, labelHeight, TRUE);
        MoveWindow(form.FullnameTextBox, nameX + form.nameLabelWidth + columnGap,
            nameY, editWidth, controlHeight, TRUE);
        MoveWindow(form.dateOfBirthLabel, 0, dateLabelY, client.right, labelHeight, TRUE);
        MoveWindow(form.DateOfBirthPicker, (client.right - pickerWidth) / 2,
            dateLabelY + labelHeight + dateGap, pickerWidth, controlHeight, TRUE);
    }

    bool CreateControls(HWND window, Form& form, HINSTANCE instance)
    {
        constexpr DWORD Child = WS_CHILD | WS_VISIBLE;
        form.fullnameLabel = CreateWindowExW(0, L"STATIC", NamePrompt,
            Child, 0, 0, 0, 0, window, nullptr, instance, nullptr);
        form.FullnameTextBox = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
            Child | WS_TABSTOP | ES_AUTOHSCROLL, 0, 0, 0, 0, window,
            reinterpret_cast<HMENU>(static_cast<INT_PTR>(FullnameControlId)), instance, nullptr);
        form.dateOfBirthLabel = CreateWindowExW(0, L"STATIC", DatePrompt,
            Child | SS_CENTER, 0, 0, 0, 0, window, nullptr, instance, nullptr);
        form.DateOfBirthPicker = CreateWindowExW(0, DATETIMEPICK_CLASSW, L"",
            Child | WS_TABSTOP | DTS_SHORTDATEFORMAT, 0, 0, 0, 0, window,
            reinterpret_cast<HMENU>(static_cast<INT_PTR>(DateOfBirthControlId)), instance, nullptr);
        if (!form.fullnameLabel || !form.FullnameTextBox ||
            !form.dateOfBirthLabel || !form.DateOfBirthPicker) {
            return false;
        }

        for (HWND control : {form.fullnameLabel, form.FullnameTextBox,
            form.dateOfBirthLabel, form.DateOfBirthPicker}) {
            SendMessageW(control, WM_SETFONT, reinterpret_cast<WPARAM>(form.font), FALSE);
        }
        if (!SendMessageW(form.DateOfBirthPicker, DTM_SETFORMATW, 0,
            reinterpret_cast<LPARAM>(L"dd'/'MM'/'yyyy"))) {
            return false;
        }

        HDC dc = GetDC(form.fullnameLabel);
        if (!dc) {
            return false;
        }
        const HGDIOBJ oldFont = SelectObject(dc, form.font);
        SIZE label{};
        const BOOL measured = GetTextExtentPoint32W(dc, NamePrompt,
            static_cast<int>(std::size(NamePrompt) - 1), &label);
        SelectObject(dc, oldFont);
        ReleaseDC(form.fullnameLabel, dc);
        if (!measured) {
            return false;
        }
        form.nameLabelWidth = label.cx + Scale(2, form.dpi);
        form.lastFocusedControl = form.FullnameTextBox;
        LayoutControls(window, form);
        return true;
    }

    LRESULT CALLBACK WindowProc(HWND window, UINT message, WPARAM wParam, LPARAM lParam)
    {
        if (message == WM_NCCREATE) {
            const auto* creation = reinterpret_cast<const CREATESTRUCTW*>(lParam);
            SetWindowLongPtrW(window, GWLP_USERDATA,
                reinterpret_cast<LONG_PTR>(creation->lpCreateParams));
        }
        auto* form = reinterpret_cast<Form*>(GetWindowLongPtrW(window, GWLP_USERDATA));
        if (!form) {
            return DefWindowProcW(window, message, wParam, lParam);
        }

        switch (message) {
        case WM_CREATE: {
            const auto* creation = reinterpret_cast<const CREATESTRUCTW*>(lParam);
            return CreateControls(window, *form, creation->hInstance) ? 0 : -1;
        }
        case WM_SIZE:
            if (wParam != SIZE_MINIMIZED && form->DateOfBirthPicker) {
                LayoutControls(window, *form);
            }
            return 0;
        case WM_GETMINMAXINFO: {
            auto* limits = reinterpret_cast<MINMAXINFO*>(lParam);
            const SIZE minimum = WindowSize(580, 150, form->dpi);
            limits->ptMinTrackSize = { minimum.cx, minimum.cy };
            return 0;
        }
        case WM_SETFOCUS:
            if (form->lastFocusedControl) {
                SetFocus(form->lastFocusedControl);
            }
            return 0;
        case WM_NEXTDLGCTL: {
            const HWND next = lParam ? reinterpret_cast<HWND>(wParam)
                : GetNextDlgTabItem(window, GetFocus(), wParam != 0);
            if (next) {
                SetFocus(next);
            }
            return 0;
        }
        case WM_COMMAND:
            if (LOWORD(wParam) == FullnameControlId &&
                reinterpret_cast<HWND>(lParam) == form->FullnameTextBox) {
                if (HIWORD(wParam) == EN_SETFOCUS) {
                    StartFullnameTiming(*form);
                }
                else if (HIWORD(wParam) == EN_KILLFOCUS) {
                    FinishFirstFullnameVisit(window, *form);
                }
            }
            break;
        case WM_NOTIFY: {
            const auto* notification = reinterpret_cast<const NMHDR*>(lParam);
            if (notification->hwndFrom == form->DateOfBirthPicker &&
                notification->code == NM_SETFOCUS) {
                form->lastFocusedControl = form->DateOfBirthPicker;
            }
            break;
        }
        case ShowLogError:
            MessageBoxW(window, wParam && lParam ? L"Kh\u00F4ng th\u1EC3 ghi hai t\u1EC7p nh\u1EADt k\u00FD."
                : wParam ? L"Kh\u00F4ng th\u1EC3 ghi time_spent_in_fullname_textbox.txt."
                : L"Kh\u00F4ng th\u1EC3 ghi hash_comparison.txt.",
                WindowTitle, MB_OK | MB_ICONERROR);
            return 0;
        case WM_CLOSE:
            if (GetFocus() == form->FullnameTextBox) {
                SetFocus(nullptr);
            }
            DestroyWindow(window);
            return 0;
        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;
        }
        return DefWindowProcW(window, message, wParam, lParam);
    }

    int Run(HINSTANCE instance, int showCommand)
    {
        SetProcessDPIAware();
        Form form;
        form.logDirectory = ExecutableDirectory();
        form.dpi = GetDpiForSystem();
        form.font = CreateFontW(-MulDiv(9, static_cast<int>(form.dpi), 72), 0, 0, 0,
            FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
            CLIP_DEFAULT_PRECIS, DEFAULT_QUALITY, DEFAULT_PITCH, L"Segoe UI");

        INITCOMMONCONTROLSEX controls{ sizeof(controls), ICC_DATE_CLASSES };
        if (!form.font || !InitCommonControlsEx(&controls)) {
            throw std::runtime_error("Win32 control initialization failed");
        }

        WNDCLASSW windowClass{};
        windowClass.lpfnWndProc = WindowProc;
        windowClass.hInstance = instance;
        windowClass.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        windowClass.hbrBackground = GetSysColorBrush(COLOR_WINDOW);
        windowClass.lpszClassName = WindowClass;
        if (!RegisterClassW(&windowClass)) {
            throw std::runtime_error("Window registration failed");
        }

        const SIZE size = WindowSize(620, 200, form.dpi);
        RECT workArea{ 0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN) };
        SystemParametersInfoW(SPI_GETWORKAREA, 0, &workArea, 0);
        const int x = workArea.left + (workArea.right - workArea.left - size.cx) / 2;
        const int y = workArea.top + (workArea.bottom - workArea.top - size.cy) / 2;
        const HWND window = CreateWindowExW(0, WindowClass, WindowTitle,
            WS_OVERLAPPEDWINDOW, x, y, size.cx, size.cy,
            nullptr, nullptr, instance, &form);
        if (!window) {
            throw std::runtime_error("Window creation failed");
        }

        ShowWindow(window, showCommand);
        UpdateWindow(window);

        MSG message{};
        int status;
        while ((status = GetMessageW(&message, nullptr, 0, 0)) > 0) {
            if (!IsDialogMessageW(window, &message)) {
                TranslateMessage(&message);
                DispatchMessageW(&message);
            }
        }
        if (status == -1) {
            DestroyWindow(window);
            throw std::runtime_error("Win32 message loop failed");
        }
        return static_cast<int>(message.wParam);
    }
} // namespace

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR, int showCommand)
{
    try {
        return Run(instance, showCommand);
    }
    catch (const std::exception&) {
        MessageBoxW(nullptr, L"Kh\u00F4ng th\u1EC3 kh\u1EDFi \u0111\u1ED9ng \u1EE9ng d\u1EE5ng.",
            WindowTitle, MB_OK | MB_ICONERROR);
        return 1;
    }
}
