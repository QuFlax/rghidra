/* A replacement for strcpy, to load instead of the real one:
 *
 *     clang -shared -o hook.dll hook_dll.c          (or: cl /LD hook_dll.c /Fehook.dll)
 *     rghidra program.exe reimport strcpy hook.dll my_strcpy
 *     rghidra program.exe export program_patched.exe
 *
 * Put hook.dll next to the patched program. The DLL must be built for the same
 * processor as the program, and the function must take the same arguments.
 */
#include <windows.h>

__declspec(dllexport) char *my_strcpy(char *to, const char *from)
{
    static const char text[] = "my_strcpy was called\n";
    DWORD written;
    char *t = to;

    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), text, sizeof text - 1, &written, NULL);
    while ((*t++ = *from++) != 0) {
    }
    return to;
}
