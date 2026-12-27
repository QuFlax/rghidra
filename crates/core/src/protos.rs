//! Prototypes of common C library and Windows API functions.

use crate::types::{Proto, TypeDb};
use std::collections::HashMap;

const LIBC: &str = "
int printf(const char *format, ...);
int fprintf(FILE *stream, const char *format, ...);
int sprintf(char *str, const char *format, ...);
int snprintf(char *str, size_t size, const char *format, ...);
int scanf(const char *format, ...);
int sscanf(const char *str, const char *format, ...);
int fscanf(FILE *stream, const char *format, ...);
int puts(const char *s);
int putchar(int c);
int getchar(void);
int putc(int c, FILE *stream);
int fputc(int c, FILE *stream);
int fputs(const char *s, FILE *stream);
char *fgets(char *s, int size, FILE *stream);
char *gets(char *s);
int fgetc(FILE *stream);
int getc(FILE *stream);
int ungetc(int c, FILE *stream);
FILE *fopen(const char *pathname, const char *mode);
int fclose(FILE *stream);
size_t fread(void *ptr, size_t size, size_t nmemb, FILE *stream);
size_t fwrite(const void *ptr, size_t size, size_t nmemb, FILE *stream);
int fseek(FILE *stream, long offset, int whence);
long ftell(FILE *stream);
int fflush(FILE *stream);
int feof(FILE *stream);
int ferror(FILE *stream);
int remove(const char *pathname);
int rename(const char *oldpath, const char *newpath);
void perror(const char *s);
void *malloc(size_t size);
void *calloc(size_t nmemb, size_t size);
void *realloc(void *ptr, size_t size);
void free(void *ptr);
void *memcpy(void *dest, const void *src, size_t n);
void *memmove(void *dest, const void *src, size_t n);
void *memset(void *s, int c, size_t n);
int memcmp(const void *s1, const void *s2, size_t n);
void *memchr(const void *s, int c, size_t n);
size_t strlen(const char *s);
size_t strnlen(const char *s, size_t maxlen);
char *strcpy(char *dest, const char *src);
char *strncpy(char *dest, const char *src, size_t n);
char *strcat(char *dest, const char *src);
char *strncat(char *dest, const char *src, size_t n);
int strcmp(const char *s1, const char *s2);
int strncmp(const char *s1, const char *s2, size_t n);
int strcasecmp(const char *s1, const char *s2);
int _stricmp(const char *s1, const char *s2);
char *strchr(const char *s, int c);
char *strrchr(const char *s, int c);
char *strstr(const char *haystack, const char *needle);
char *strtok(char *str, const char *delim);
char *strdup(const char *s);
char *strerror(int errnum);
int atoi(const char *nptr);
long atol(const char *nptr);
long strtol(const char *nptr, char **endptr, int base);
unsigned long strtoul(const char *nptr, char **endptr, int base);
long long strtoll(const char *nptr, char **endptr, int base);
char *getenv(const char *name);
void exit(int status);
void _exit(int status);
void abort(void);
int atexit(void *function);
int rand(void);
void srand(unsigned int seed);
int abs(int j);
void qsort(void *base, size_t nmemb, size_t size, void *compar);
int isalpha(int c);
int isdigit(int c);
int isalnum(int c);
int isspace(int c);
int isupper(int c);
int islower(int c);
int toupper(int c);
int tolower(int c);
time_t time(time_t *tloc);
int open(const char *pathname, int flags, ...);
ssize_t read(int fd, void *buf, size_t count);
ssize_t write(int fd, const void *buf, size_t count);
int close(int fd);
off_t lseek(int fd, off_t offset, int whence);
unsigned int sleep(unsigned int seconds);
int usleep(unsigned int usec);
int getpid(void);
int fork(void);
int execve(const char *pathname, char **argv, char **envp);
int system(const char *command);
int socket(int domain, int type, int protocol);
int connect(SOCKET sockfd, const void *addr, int addrlen);
int bind(SOCKET sockfd, const void *addr, int addrlen);
int listen(SOCKET sockfd, int backlog);
SOCKET accept(SOCKET sockfd, void *addr, int *addrlen);
ssize_t send(SOCKET sockfd, const void *buf, size_t len, int flags);
ssize_t recv(SOCKET sockfd, void *buf, size_t len, int flags);
void *mmap(void *addr, size_t length, int prot, int flags, int fd, off_t offset);
int munmap(void *addr, size_t length);
int mprotect(void *addr, size_t len, int prot);
void __stack_chk_fail(void);
void __assert_fail(const char *assertion, const char *file, unsigned int line, const char *function);
void *__memcpy_chk(void *dest, const void *src, size_t len, size_t destlen);
int __printf_chk(int flag, const char *format, ...);
int __fprintf_chk(FILE *stream, int flag, const char *format, ...);
int __sprintf_chk(char *str, int flag, size_t slen, const char *format, ...);
";

const WINAPI: &str = "
stdcall HANDLE CreateFileA(LPCSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode, LPVOID lpSecurityAttributes, DWORD dwCreationDisposition, DWORD dwFlagsAndAttributes, HANDLE hTemplateFile);
stdcall HANDLE CreateFileW(LPCWSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode, LPVOID lpSecurityAttributes, DWORD dwCreationDisposition, DWORD dwFlagsAndAttributes, HANDLE hTemplateFile);
stdcall BOOL ReadFile(HANDLE hFile, LPVOID lpBuffer, DWORD nNumberOfBytesToRead, LPDWORD lpNumberOfBytesRead, LPVOID lpOverlapped);
stdcall BOOL WriteFile(HANDLE hFile, LPCVOID lpBuffer, DWORD nNumberOfBytesToWrite, LPDWORD lpNumberOfBytesWritten, LPVOID lpOverlapped);
stdcall BOOL CloseHandle(HANDLE hObject);
stdcall DWORD GetFileSize(HANDLE hFile, LPDWORD lpFileSizeHigh);
stdcall DWORD SetFilePointer(HANDLE hFile, LONG lDistanceToMove, LONG *lpDistanceToMoveHigh, DWORD dwMoveMethod);
stdcall BOOL DeleteFileA(LPCSTR lpFileName);
stdcall BOOL DeleteFileW(LPCWSTR lpFileName);
stdcall BOOL CopyFileW(LPCWSTR lpExistingFileName, LPCWSTR lpNewFileName, BOOL bFailIfExists);
stdcall BOOL MoveFileW(LPCWSTR lpExistingFileName, LPCWSTR lpNewFileName);
stdcall DWORD GetFileAttributesA(LPCSTR lpFileName);
stdcall DWORD GetFileAttributesW(LPCWSTR lpFileName);
stdcall BOOL CreateDirectoryW(LPCWSTR lpPathName, LPVOID lpSecurityAttributes);
stdcall HANDLE FindFirstFileW(LPCWSTR lpFileName, LPVOID lpFindFileData);
stdcall BOOL FindNextFileW(HANDLE hFindFile, LPVOID lpFindFileData);
stdcall BOOL FindClose(HANDLE hFindFile);
stdcall LPVOID VirtualAlloc(LPVOID lpAddress, SIZE_T dwSize, DWORD flAllocationType, DWORD flProtect);
stdcall BOOL VirtualFree(LPVOID lpAddress, SIZE_T dwSize, DWORD dwFreeType);
stdcall BOOL VirtualProtect(LPVOID lpAddress, SIZE_T dwSize, DWORD flNewProtect, PDWORD lpflOldProtect);
stdcall SIZE_T VirtualQuery(LPCVOID lpAddress, LPVOID lpBuffer, SIZE_T dwLength);
stdcall LPVOID VirtualAllocEx(HANDLE hProcess, LPVOID lpAddress, SIZE_T dwSize, DWORD flAllocationType, DWORD flProtect);
stdcall BOOL WriteProcessMemory(HANDLE hProcess, LPVOID lpBaseAddress, LPCVOID lpBuffer, SIZE_T nSize, SIZE_T *lpNumberOfBytesWritten);
stdcall BOOL ReadProcessMemory(HANDLE hProcess, LPCVOID lpBaseAddress, LPVOID lpBuffer, SIZE_T nSize, SIZE_T *lpNumberOfBytesRead);
stdcall HANDLE OpenProcess(DWORD dwDesiredAccess, BOOL bInheritHandle, DWORD dwProcessId);
stdcall HANDLE CreateRemoteThread(HANDLE hProcess, LPVOID lpThreadAttributes, SIZE_T dwStackSize, LPVOID lpStartAddress, LPVOID lpParameter, DWORD dwCreationFlags, LPDWORD lpThreadId);
stdcall HANDLE CreateThread(LPVOID lpThreadAttributes, SIZE_T dwStackSize, LPVOID lpStartAddress, LPVOID lpParameter, DWORD dwCreationFlags, LPDWORD lpThreadId);
stdcall BOOL CreateProcessA(LPCSTR lpApplicationName, LPSTR lpCommandLine, LPVOID lpProcessAttributes, LPVOID lpThreadAttributes, BOOL bInheritHandles, DWORD dwCreationFlags, LPVOID lpEnvironment, LPCSTR lpCurrentDirectory, LPVOID lpStartupInfo, LPVOID lpProcessInformation);
stdcall BOOL CreateProcessW(LPCWSTR lpApplicationName, LPWSTR lpCommandLine, LPVOID lpProcessAttributes, LPVOID lpThreadAttributes, BOOL bInheritHandles, DWORD dwCreationFlags, LPVOID lpEnvironment, LPCWSTR lpCurrentDirectory, LPVOID lpStartupInfo, LPVOID lpProcessInformation);
stdcall HANDLE GetCurrentProcess(void);
stdcall DWORD GetCurrentProcessId(void);
stdcall HANDLE GetCurrentThread(void);
stdcall DWORD GetCurrentThreadId(void);
stdcall void ExitProcess(UINT uExitCode);
stdcall BOOL TerminateProcess(HANDLE hProcess, UINT uExitCode);
stdcall void ExitThread(DWORD dwExitCode);
stdcall DWORD WaitForSingleObject(HANDLE hHandle, DWORD dwMilliseconds);
stdcall DWORD WaitForMultipleObjects(DWORD nCount, HANDLE *lpHandles, BOOL bWaitAll, DWORD dwMilliseconds);
stdcall HANDLE CreateEventW(LPVOID lpEventAttributes, BOOL bManualReset, BOOL bInitialState, LPCWSTR lpName);
stdcall BOOL SetEvent(HANDLE hEvent);
stdcall BOOL ResetEvent(HANDLE hEvent);
stdcall HANDLE CreateMutexW(LPVOID lpMutexAttributes, BOOL bInitialOwner, LPCWSTR lpName);
stdcall BOOL ReleaseMutex(HANDLE hMutex);
stdcall void Sleep(DWORD dwMilliseconds);
stdcall void InitializeCriticalSection(LPVOID lpCriticalSection);
stdcall void EnterCriticalSection(LPVOID lpCriticalSection);
stdcall void LeaveCriticalSection(LPVOID lpCriticalSection);
stdcall void DeleteCriticalSection(LPVOID lpCriticalSection);
stdcall HMODULE LoadLibraryA(LPCSTR lpLibFileName);
stdcall HMODULE LoadLibraryW(LPCWSTR lpLibFileName);
stdcall HMODULE LoadLibraryExW(LPCWSTR lpLibFileName, HANDLE hFile, DWORD dwFlags);
stdcall BOOL FreeLibrary(HMODULE hLibModule);
stdcall FARPROC GetProcAddress(HMODULE hModule, LPCSTR lpProcName);
stdcall HMODULE GetModuleHandleA(LPCSTR lpModuleName);
stdcall HMODULE GetModuleHandleW(LPCWSTR lpModuleName);
stdcall DWORD GetModuleFileNameA(HMODULE hModule, LPSTR lpFilename, DWORD nSize);
stdcall DWORD GetModuleFileNameW(HMODULE hModule, LPWSTR lpFilename, DWORD nSize);
stdcall LPSTR GetCommandLineA(void);
stdcall LPWSTR GetCommandLineW(void);
stdcall DWORD GetEnvironmentVariableW(LPCWSTR lpName, LPWSTR lpBuffer, DWORD nSize);
stdcall DWORD GetLastError(void);
stdcall void SetLastError(DWORD dwErrCode);
stdcall HANDLE GetStdHandle(DWORD nStdHandle);
stdcall BOOL WriteConsoleA(HANDLE hConsoleOutput, const void *lpBuffer, DWORD nNumberOfCharsToWrite, LPDWORD lpNumberOfCharsWritten, LPVOID lpReserved);
stdcall BOOL WriteConsoleW(HANDLE hConsoleOutput, const void *lpBuffer, DWORD nNumberOfCharsToWrite, LPDWORD lpNumberOfCharsWritten, LPVOID lpReserved);
stdcall HANDLE GetProcessHeap(void);
stdcall LPVOID HeapAlloc(HANDLE hHeap, DWORD dwFlags, SIZE_T dwBytes);
stdcall BOOL HeapFree(HANDLE hHeap, DWORD dwFlags, LPVOID lpMem);
stdcall LPVOID HeapReAlloc(HANDLE hHeap, DWORD dwFlags, LPVOID lpMem, SIZE_T dwBytes);
stdcall SIZE_T HeapSize(HANDLE hHeap, DWORD dwFlags, LPCVOID lpMem);
stdcall HANDLE HeapCreate(DWORD flOptions, SIZE_T dwInitialSize, SIZE_T dwMaximumSize);
stdcall HLOCAL LocalAlloc(UINT uFlags, SIZE_T uBytes);
stdcall HLOCAL LocalFree(HLOCAL hMem);
stdcall HGLOBAL GlobalAlloc(UINT uFlags, SIZE_T dwBytes);
stdcall HGLOBAL GlobalFree(HGLOBAL hMem);
stdcall int MultiByteToWideChar(UINT CodePage, DWORD dwFlags, LPCSTR lpMultiByteStr, int cbMultiByte, LPWSTR lpWideCharStr, int cchWideChar);
stdcall int WideCharToMultiByte(UINT CodePage, DWORD dwFlags, LPCWSTR lpWideCharStr, int cchWideChar, LPSTR lpMultiByteStr, int cbMultiByte, LPCSTR lpDefaultChar, BOOL *lpUsedDefaultChar);
stdcall int lstrlenA(LPCSTR lpString);
stdcall int lstrlenW(LPCWSTR lpString);
stdcall BOOL IsDebuggerPresent(void);
stdcall void OutputDebugStringA(LPCSTR lpOutputString);
stdcall void OutputDebugStringW(LPCWSTR lpOutputString);
stdcall BOOL QueryPerformanceCounter(LPVOID lpPerformanceCount);
stdcall BOOL QueryPerformanceFrequency(LPVOID lpFrequency);
stdcall DWORD GetTickCount(void);
stdcall void GetSystemTimeAsFileTime(LPVOID lpSystemTimeAsFileTime);
stdcall void GetSystemInfo(LPVOID lpSystemInfo);
stdcall LPVOID SetUnhandledExceptionFilter(LPVOID lpTopLevelExceptionFilter);
stdcall LONG UnhandledExceptionFilter(LPVOID ExceptionInfo);
stdcall DWORD TlsAlloc(void);
stdcall LPVOID TlsGetValue(DWORD dwTlsIndex);
stdcall BOOL TlsSetValue(DWORD dwTlsIndex, LPVOID lpTlsValue);
stdcall int MessageBoxA(HWND hWnd, LPCSTR lpText, LPCSTR lpCaption, UINT uType);
stdcall int MessageBoxW(HWND hWnd, LPCWSTR lpText, LPCWSTR lpCaption, UINT uType);
stdcall HWND CreateWindowExW(DWORD dwExStyle, LPCWSTR lpClassName, LPCWSTR lpWindowName, DWORD dwStyle, int X, int Y, int nWidth, int nHeight, HWND hWndParent, HMENU hMenu, HINSTANCE hInstance, LPVOID lpParam);
stdcall HWND FindWindowA(LPCSTR lpClassName, LPCSTR lpWindowName);
stdcall HWND FindWindowW(LPCWSTR lpClassName, LPCWSTR lpWindowName);
stdcall BOOL ShowWindow(HWND hWnd, int nCmdShow);
stdcall BOOL UpdateWindow(HWND hWnd);
stdcall BOOL DestroyWindow(HWND hWnd);
stdcall BOOL GetMessageW(LPVOID lpMsg, HWND hWnd, UINT wMsgFilterMin, UINT wMsgFilterMax);
stdcall BOOL TranslateMessage(LPVOID lpMsg);
stdcall LRESULT DispatchMessageW(LPVOID lpMsg);
stdcall LRESULT DefWindowProcW(HWND hWnd, UINT Msg, WPARAM wParam, LPARAM lParam);
stdcall LRESULT SendMessageW(HWND hWnd, UINT Msg, WPARAM wParam, LPARAM lParam);
stdcall BOOL PostMessageW(HWND hWnd, UINT Msg, WPARAM wParam, LPARAM lParam);
stdcall void PostQuitMessage(int nExitCode);
stdcall LSTATUS RegOpenKeyExA(HKEY hKey, LPCSTR lpSubKey, DWORD ulOptions, REGSAM samDesired, PHKEY phkResult);
stdcall LSTATUS RegOpenKeyExW(HKEY hKey, LPCWSTR lpSubKey, DWORD ulOptions, REGSAM samDesired, PHKEY phkResult);
stdcall LSTATUS RegQueryValueExA(HKEY hKey, LPCSTR lpValueName, LPDWORD lpReserved, LPDWORD lpType, LPBYTE lpData, LPDWORD lpcbData);
stdcall LSTATUS RegQueryValueExW(HKEY hKey, LPCWSTR lpValueName, LPDWORD lpReserved, LPDWORD lpType, LPBYTE lpData, LPDWORD lpcbData);
stdcall LSTATUS RegSetValueExW(HKEY hKey, LPCWSTR lpValueName, DWORD Reserved, DWORD dwType, const BYTE *lpData, DWORD cbData);
stdcall LSTATUS RegCreateKeyExW(HKEY hKey, LPCWSTR lpSubKey, DWORD Reserved, LPWSTR lpClass, DWORD dwOptions, REGSAM samDesired, LPVOID lpSecurityAttributes, PHKEY phkResult, LPDWORD lpdwDisposition);
stdcall LSTATUS RegCloseKey(HKEY hKey);
stdcall BOOL OpenProcessToken(HANDLE ProcessHandle, DWORD DesiredAccess, PHANDLE TokenHandle);
stdcall int WSAStartup(WORD wVersionRequested, LPVOID lpWSAData);
stdcall int WSACleanup(void);
stdcall int WSAGetLastError(void);
stdcall HANDLE InternetOpenW(LPCWSTR lpszAgent, DWORD dwAccessType, LPCWSTR lpszProxy, LPCWSTR lpszProxyBypass, DWORD dwFlags);
stdcall HANDLE InternetOpenUrlW(HANDLE hInternet, LPCWSTR lpszUrl, LPCWSTR lpszHeaders, DWORD dwHeadersLength, DWORD dwFlags, DWORD_PTR dwContext);
";

/// Prototype of a library function by its symbol name (decorations removed).
#[derive(Debug)]
pub struct Protos {
    map: HashMap<String, Proto>,
}

impl Protos {
    pub fn new(db: &TypeDb) -> Protos {
        let mut map = HashMap::new();
        for line in LIBC.lines().chain(WINAPI.lines()) {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            if let Ok((n, p)) = db.parse_proto(line) {
                map.insert(n, p);
            }
        }
        Protos { map }
    }

    pub fn get(&self, name: &str) -> Option<&Proto> {
        let mut n = name.strip_prefix("__imp_").unwrap_or(name);
        if let Some(i) = n.rfind('@') {
            if i > 0 && i + 1 < n.len() && n[i + 1..].chars().all(|c| c.is_ascii_digit()) {
                n = &n[..i];
            }
        }
        if let Some(p) = self.map.get(n) {
            return Some(p);
        }
        // versioned ELF names and 32-bit cdecl underscores
        let n = n.split("@@").next().unwrap_or(n);
        self.map.get(n).or_else(|| n.strip_prefix('_').and_then(|n| self.map.get(n)))
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_builtin_prototype_parses() {
        let db = TypeDb::new(8, 4);
        for line in LIBC.lines().chain(WINAPI.lines()) {
            let line = line.trim();
            if !line.is_empty() {
                db.parse_proto(line).unwrap_or_else(|e| panic!("{}: {}", line, e));
            }
        }
    }
}
