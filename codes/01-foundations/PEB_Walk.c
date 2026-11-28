/*
 * PEB_Walk.c
 *
 * Full PEB walking chain on x64 Windows:
 *   gs:[0x60] -> PEB -> Ldr -> InMemoryOrderModuleList -> kernel32.dll
 *   -> Export Table -> GetProcAddress -> any API in the system
 *
 * No Import Table needed for any of the resolved functions.
 * The only imports this binary uses are printf and strcmp (CRT),
 * and the normal GetProcAddress for the verification step at the end.
 *
 * Compile (MSVC x64):
 *   cl.exe PEB_Walk.c /Fe:PEB_Walk.exe
 *
 * Compile (MSVC x64, no CRT dependency for the core logic):
 *   cl.exe PEB_Walk.c /Fe:PEB_Walk.exe /O2
 */

#include <windows.h>
#include <intrin.h>
#include <stdio.h>

/* ============================================================
   Structure definitions (manual)

   We define PEB, LDR, and module entry structures by hand
   instead of pulling winternl.h. Every offset matches x64
   Windows 10/11. This way you see the layout the shellcode
   actually walks through.
   ============================================================ */

typedef struct _UNICODE_STR {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} UNICODE_STR;

/*  PEB_LDR_DATA                offset
    Length                      0x00   (ULONG)
    Initialized                0x04   (BOOLEAN + 3 pad)
    SsHandle                   0x08   (PVOID)
    InLoadOrderModuleList       0x10   (LIST_ENTRY)
    InMemoryOrderModuleList     0x20   (LIST_ENTRY)   <-- we use this one
    InInitializationOrderML     0x30   (LIST_ENTRY)                       */
typedef struct _PEB_LDR_M {
    ULONG      Length;
    BOOLEAN    Initialized;
    PVOID      SsHandle;
    LIST_ENTRY InLoadOrderModuleList;
    LIST_ENTRY InMemoryOrderModuleList;
    LIST_ENTRY InInitializationOrderModuleList;
} PEB_LDR_M;

/*  LDR_DATA_TABLE_ENTRY        offset
    InLoadOrderLinks            0x00   (LIST_ENTRY, 16 bytes)
    InMemoryOrderLinks          0x10   (LIST_ENTRY, 16 bytes)
    InInitializationOrderLinks  0x20   (LIST_ENTRY, 16 bytes)
    DllBase                     0x30   (PVOID)
    EntryPoint                  0x38   (PVOID)
    SizeOfImage                 0x40   (ULONG + 4 pad)
    FullDllName                 0x48   (UNICODE_STRING, 16 bytes)
    BaseDllName                 0x58   (UNICODE_STRING, 16 bytes)         */
typedef struct _LDR_ENTRY_M {
    LIST_ENTRY  InLoadOrderLinks;
    LIST_ENTRY  InMemoryOrderLinks;
    LIST_ENTRY  InInitializationOrderLinks;
    PVOID       DllBase;
    PVOID       EntryPoint;
    ULONG       SizeOfImage;
    UNICODE_STR FullDllName;
    UNICODE_STR BaseDllName;
} LDR_ENTRY_M;

/*  PEB (partial)                offset
    InheritedAddressSpace        0x00   (BYTE)
    ReadImageFileExecOptions     0x01   (BYTE)
    BeingDebugged                0x02   (BYTE)
    BitField + padding           0x03   (5 bytes)
    Mutant                       0x08   (PVOID)
    ImageBaseAddress             0x10   (PVOID)
    Ldr                          0x18   (PEB_LDR_DATA*)                   */
typedef struct _PEB_M {
    BYTE       Reserved1[2];
    BYTE       BeingDebugged;
    BYTE       Reserved2[5];
    PVOID      Mutant;
    PVOID      ImageBaseAddress;
    PEB_LDR_M *Ldr;
} PEB_M;


/* ============================================================
   Typedefs for resolved APIs
   ============================================================ */

typedef HMODULE (WINAPI *fnLoadLibraryA)(LPCSTR);
typedef FARPROC (WINAPI *fnGetProcAddress)(HMODULE, LPCSTR);


/* ============================================================
   GetPEB - read PEB address straight from the GS register
   ============================================================ */

PEB_M *GetPEB(void) {
    return (PEB_M *)__readgsqword(0x60);
}


/* ============================================================
   FindDllBase - walk InMemoryOrderModuleList until we hit
   a module whose BaseDllName matches (case-insensitive)
   ============================================================ */

PVOID FindDllBase(const wchar_t *targetName) {
    PEB_M      *peb = GetPEB();
    PEB_LDR_M  *ldr = peb->Ldr;

    LIST_ENTRY *head    = &ldr->InMemoryOrderModuleList;
    LIST_ENTRY *current = head->Flink;

    while (current != head) {
        LDR_ENTRY_M *entry =
            CONTAINING_RECORD(current, LDR_ENTRY_M, InMemoryOrderLinks);

        if (entry->BaseDllName.Buffer != NULL) {
            if (_wcsicmp(entry->BaseDllName.Buffer, targetName) == 0)
                return entry->DllBase;
        }
        current = current->Flink;
    }
    return NULL;
}


/* ============================================================
   FindExport - parse a DLL's PE export directory to resolve
   a function by name. This is what GetProcAddress does
   internally, but here we call no API at all.
   ============================================================ */

FARPROC FindExport(PVOID dllBase, const char *funcName) {
    PBYTE base = (PBYTE)dllBase;

    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE)
        return NULL;

    PIMAGE_NT_HEADERS nt =
        (PIMAGE_NT_HEADERS)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE)
        return NULL;

    DWORD exportRVA = nt->OptionalHeader
                        .DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT]
                        .VirtualAddress;
    DWORD exportSize = nt->OptionalHeader
                        .DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT]
                        .Size;
    if (exportRVA == 0)
        return NULL;

    PIMAGE_EXPORT_DIRECTORY exports =
        (PIMAGE_EXPORT_DIRECTORY)(base + exportRVA);

    PDWORD names    = (PDWORD)(base + exports->AddressOfNames);
    PDWORD funcs    = (PDWORD)(base + exports->AddressOfFunctions);
    PWORD  ordinals = (PWORD)(base + exports->AddressOfNameOrdinals);

    for (DWORD i = 0; i < exports->NumberOfNames; i++) {
        char *name = (char *)(base + names[i]);
        if (strcmp(name, funcName) == 0) {
            DWORD funcRVA = funcs[ordinals[i]];

            // forwarded export: the RVA points inside the export
            // directory itself (it's a string like "NTDLL.RtlSomething").
            // real shellcode follows the forward. we skip it here.
            if (funcRVA >= exportRVA && funcRVA < exportRVA + exportSize)
                continue;

            return (FARPROC)(base + funcRVA);
        }
    }
    return NULL;
}


/* ============================================================
   main
   ============================================================ */

int main(void) {

    printf("=== PEB Walk ===\n\n");

    /* ---- PEB info ---- */

    PEB_M *peb = GetPEB();
    printf("[*] PEB address:     %p\n", peb);
    printf("[*] BeingDebugged:   %d\n", peb->BeingDebugged);
    printf("[*] ImageBase:       %p\n\n", peb->ImageBaseAddress);

    /* ---- find kernel32.dll ---- */

    PVOID k32 = FindDllBase(L"kernel32.dll");
    if (!k32) {
        printf("[-] kernel32.dll not found\n");
        return 1;
    }
    printf("[+] kernel32.dll:    %p\n", k32);

    /* ---- resolve GetProcAddress from the export table ---- */

    fnGetProcAddress myGetProcAddress =
        (fnGetProcAddress)FindExport(k32, "GetProcAddress");
    if (!myGetProcAddress) {
        printf("[-] GetProcAddress not found in exports\n");
        return 1;
    }
    printf("[+] GetProcAddress:  %p\n", myGetProcAddress);

    /* ---- use it to resolve LoadLibraryA ---- */

    fnLoadLibraryA myLoadLibraryA =
        (fnLoadLibraryA)myGetProcAddress((HMODULE)k32, "LoadLibraryA");
    if (!myLoadLibraryA) {
        printf("[-] LoadLibraryA not found\n");
        return 1;
    }
    printf("[+] LoadLibraryA:    %p\n\n", myLoadLibraryA);

    /* ---- resolve injection APIs (all from kernel32) ---- */

    FARPROC pOpenProcess       = myGetProcAddress((HMODULE)k32, "OpenProcess");
    FARPROC pVirtualAllocEx    = myGetProcAddress((HMODULE)k32, "VirtualAllocEx");
    FARPROC pWriteProcessMemory= myGetProcAddress((HMODULE)k32, "WriteProcessMemory");
    FARPROC pCreateRemoteThread= myGetProcAddress((HMODULE)k32, "CreateRemoteThread");

    printf("[+] Injection APIs resolved (not in our Import Table):\n");
    printf("    OpenProcess:          %p\n",   pOpenProcess);
    printf("    VirtualAllocEx:       %p\n",   pVirtualAllocEx);
    printf("    WriteProcessMemory:   %p\n",   pWriteProcessMemory);
    printf("    CreateRemoteThread:   %p\n\n", pCreateRemoteThread);

    /* ---- load a DLL that wasn't loaded before ---- */

    HMODULE user32 = myLoadLibraryA("user32.dll");
    FARPROC pMessageBoxA = myGetProcAddress(user32, "MessageBoxA");
    printf("[+] Loaded user32.dll:    %p\n", user32);
    printf("    MessageBoxA:          %p\n\n", pMessageBoxA);

    /* ---- also grab ntdll for direct syscall-level APIs ---- */

    PVOID ntdll = FindDllBase(L"ntdll.dll");
    if (ntdll) {
        FARPROC pNtAllocVM  = FindExport(ntdll, "NtAllocateVirtualMemory");
        FARPROC pNtWriteVM  = FindExport(ntdll, "NtWriteVirtualMemory");
        FARPROC pNtCreateTh = FindExport(ntdll, "NtCreateThreadEx");

        printf("[+] ntdll.dll:            %p\n", ntdll);
        printf("    NtAllocateVirtualMemory:  %p\n",   pNtAllocVM);
        printf("    NtWriteVirtualMemory:     %p\n",   pNtWriteVM);
        printf("    NtCreateThreadEx:         %p\n\n", pNtCreateTh);
    }

    /* ---- verification: our resolved GetProcAddress vs the imported one ---- */

    printf("[*] Verification:\n");
    printf("    GetProcAddress (import table): %p\n", GetProcAddress);
    printf("    GetProcAddress (PEB walk):     %p\n", myGetProcAddress);
    printf("    Match: %s\n\n",
        ((PVOID)GetProcAddress == (PVOID)myGetProcAddress) ? "YES" : "NO");

    /* ---- list all loaded modules from the PEB ---- */

    printf("[*] Loaded modules:\n");
    PEB_LDR_M  *ldr  = peb->Ldr;
    LIST_ENTRY *head  = &ldr->InMemoryOrderModuleList;
    LIST_ENTRY *cur   = head->Flink;
    int idx = 0;

    while (cur != head) {
        LDR_ENTRY_M *e =
            CONTAINING_RECORD(cur, LDR_ENTRY_M, InMemoryOrderLinks);
        if (e->BaseDllName.Buffer) {
            printf("    [%2d] %-30ws  %p  (0x%X bytes)\n",
                idx, e->BaseDllName.Buffer, e->DllBase, e->SizeOfImage);
        }
        cur = cur->Flink;
        idx++;
    }

    printf("\n[*] Done. All APIs resolved through PEB walk.\n");
    printf("    None of them appear in this binary's Import Table.\n");

    return 0;
}
