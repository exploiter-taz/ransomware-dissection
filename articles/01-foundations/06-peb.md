## ال PEB وازاي ال Malware بيلاقي APIs

في مقال ال Windows API شفنا ان ال malware بيقدر يحمل functions وقت ال runtime بـ `LoadLibraryW` و `GetProcAddress` عشان متظهرش في ال Import Table
بس في مشكلة: `LoadLibraryW` و `GetProcAddress` نفسهم بيظهروا في ال imports اي analyst بيفتح ال binary ويشوفهم هيفهم ان في dynamic loading بيحصل

الحل؟ ال malware يلاقي `GetProcAddress` بنفسه من غير ما يستخدم ال Import Table خالص وده بيبدأ من مكان واحد: ال PEB

## ايه هو ال PEB

ال Process Environment Block هو structure في ال memory فيه كل حاجة ال process محتاج يعرفها عن نفسه
ال image base address، ال command line اللي اتشغل بيها، environment variables، و الاهم: قايمة بكل ال DLLs المحملة في ال process

ال PEB موجود في user-mode memory. اي كود شغال في ال process يقدر يوصله مفيش syscall، مفيش API call، مفيش حاجة ال EDR يقدر يحط عليها hook
ده memory read عادي

## من ال CPU لل PEB

ال x86 architecture فيها segment registers (CS, DS, SS, ES, FS, GS) من ايام ال real mode
في ال 64-bit mode معظمهم فقدوا معناهم القديم، بس FS و GS فضلوا مميزين: ال OS بيستخدمهم ك pointers ل per-thread data

على Windows x64 ال GS register بيشاور على ال TEB (Thread Environment Block) الخاص بال thread الحالي. كل thread ليه TEB مختلف، فكل thread بيقرأ `gs:[0]` بيوصل لل data بتاعته هو

ال kernel بيعمل setup لل GS base address عن طريق ال MSR register [`IA32_KERNEL_GS_BASE`](https://github.com/exploiter-taz/kernel-from-zero/blob/master/03-MSRs/NOTES.md#swapgs-and-ia32_kernel_gs_base) (اتكلمنا عنه في ال kernel repo). ال [`swapgs`](https://github.com/exploiter-taz/kernel-from-zero/blob/master/03-MSRs/DEEP-DIVE.md#swapgs-and-the-kpcr-attack-surface) instruction بتبدل بين ال user-mode GS و ال kernel-mode GS وقت ال syscall

ال TEB فيه pointer لل PEB عند offset `0x60`

```
GS:[0x00]  → TEB start
GS:[0x60]  → PEB pointer
```

في ال assembly:

```asm
mov  rax, gs:[0x60]    ; rax = pointer لل PEB
```

سطر واحد مفيش function call مفيش string. مفيش حاجة تظهر في ال imports ولا في ال strings
ده اول سبب ال shellcode بيحب ال PEB: مفيش اي trace

في مقال ال assembly اتكلمنا ان ال TEB هو اللي GS بيشاور عليه
دلوقتي بنستخدم ال معلومة دي فعلا

## جوا ال PEB

```c
typedef struct _PEB {
    BOOLEAN InheritedAddressSpace;         // 0x00
    BOOLEAN ReadImageFileExecOptions;      // 0x01
    BOOLEAN BeingDebugged;                 // 0x02  ← anti-debug check
    // ...
    PVOID ImageBaseAddress;                // 0x10  ← base address بتاع ال exe
    PPEB_LDR_DATA Ldr;                     // 0x18  ← قايمة ال DLLs المحملة
    PRTL_USER_PROCESS_PARAMETERS ProcessParameters;  // 0x20
    // ...
} PEB;
```

ال **BeingDebugged** عند offset `0x02` لو قيمته 1 يبقى في debugger متعلق بال process كتير من ال malware بيتشيك عليه:

```asm
mov  rax, gs:[0x60]       ; PEB
movzx eax, byte [rax+2]   ; BeingDebugged
test eax, eax
jnz  exit_process          ; لو 1 اطلع
```

ده ابسط anti-debug check موجود
ال `IsDebuggerPresent()` في ال Win32 API بتعمل نفس الحاجة بالظبط بس من جوا function call
ال malware بيقرأ ال PEB مباشرة عشان يتجنب ال hook على `IsDebuggerPresent`

ال **Ldr** عند offset `0x18` الاسم اختصار ل Loader، لان ده ال structure اللي ال Windows loader (اللي بيحمل ال exe و ال DLLs في ال memory) بيسجل فيه كل module حمله

 فكل DLL ال process استخدمها، سواء لان ال exe طالبها في ال Import Table او حد نادى `LoadLibrary` وقت التشغيل، ليها entry في القايمة دي. ال Ldr pointer بيوصلنا لل `PEB_LDR_DATA` structure اللي جواها تلات linked lists بكل ال modules دي

## ال Ldr وقايمة ال DLLs

```c
typedef struct _PEB_LDR_DATA {
    ULONG Length;
    BOOLEAN Initialized;
    // ...
    LIST_ENTRY InLoadOrderModuleList;       // ترتيب التحميل
    LIST_ENTRY InMemoryOrderModuleList;     // ترتيب في ال memory
    LIST_ENTRY InInitializationOrderModuleList; // ترتيب ال initialization
} PEB_LDR_DATA;
```

تلات قوايم مختلفة لنفس ال DLLs بس مرتبة بشكل مختلف
ال shellcode غالبا بيستخدم **InMemoryOrderModuleList** لان ترتيبها ثابت تقريبا:

```
Entry 0: ال exe نفسه
Entry 1: ntdll.dll
Entry 2: kernel32.dll    ← ده اللي عايزينه
```

كل entry في القايمة هي `LDR_DATA_TABLE_ENTRY`:

```c
typedef struct _LDR_DATA_TABLE_ENTRY {
    LIST_ENTRY InLoadOrderLinks;
    LIST_ENTRY InMemoryOrderLinks;
    LIST_ENTRY InInitializationOrderLinks;
    PVOID DllBase;                          // ← base address بتاع ال DLL
    PVOID EntryPoint;
    ULONG SizeOfImage;
    UNICODE_STRING FullDllName;             // المسار الكامل
    UNICODE_STRING BaseDllName;             // الاسم بس (kernel32.dll)
    // ...
} LDR_DATA_TABLE_ENTRY;
```

ال `DllBase` هو ال base address بتاع ال DLL في ال memory
لما نلاقي kernel32.dll هناخد ال `DllBase` بتاعه ومنه نقدر نعمل parse لل Export Table ونلاقي اي function

## ال chain كاملة

```
gs:[0x60]                    → PEB
PEB + 0x18                   → Ldr (PEB_LDR_DATA*)
Ldr + 0x20                   → InMemoryOrderModuleList.Flink
                               (اول entry = ال exe)

Flink                        → تاني entry = ntdll.dll
Flink                        → تالت entry = kernel32.dll

Entry + 0x20                 → DllBase (base address بتاع kernel32.dll)
```

في ال assembly:

```asm
mov  rax, gs:[0x60]          ; PEB
mov  rax, [rax+0x18]         ; Ldr
mov  rax, [rax+0x20]         ; InMemoryOrderModuleList.Flink (first entry)
mov  rax, [rax]              ; second entry (ntdll.dll)
mov  rax, [rax]              ; third entry (kernel32.dll)
mov  rax, [rax+0x20]         ; DllBase of kernel32.dll
; rax دلوقتي فيه base address بتاع kernel32.dll
```

ال 6 instructions مفيش اي API call مفيش اي string ظاهرة مفيش اي import
 كل دي memory reads عاديه

بس خد بالك: الترتيب ده (exe, ntdll, kernel32) ثابت في معظم الحالات بس مش مضمون 100%
ال shellcode الاذكى بيلف على القايمة ويقارن اسم ال DLL بدل ما يعتمد على الترتيب

## طيب لقينا kernel32.dll. وبعدين؟

عندنا ال base address و محتاجين نلاقي `GetProcAddress` جوا kernel32.dll لو لقيناها نقدر نحمل اي function تانية في ال system

ال DLL ملف PE زي اي exe في مقال ال PE شرحنا ال Data Directories
ال Export Directory (index 0) فيه قايمة بكل ال functions ال DLL بيعملها export

```
kernel32.dll base address
  → DOS Header → e_lfanew → PE Header
  → Optional Header → DataDirectory[0] → Export Directory RVA
  → Export Directory:
      AddressOfFunctions     (array بتاعت ال function addresses)
      AddressOfNames         (array بتاعت ال function names)
      AddressOfNameOrdinals  (array بتربط ال name index ب function index)
      NumberOfNames          (عدد ال named exports)
```

عشان تلاقي function باسمها:

```
1. لف على AddressOfNames
2. قارن كل name string بالاسم اللي بتدور عليه
3. لما تلاقيه، خد ال index بتاعه
4. استخدم ال index في AddressOfNameOrdinals عشان تجيب ال ordinal
5. استخدم ال ordinal في AddressOfFunctions عشان تجيب ال address
6. اجمع ال address على ال DLL base = الـ function address الحقيقي
```

ده كتير كود بس الفكرة بسيطة: بتدور في array من strings لحد ما تلاقي الاسم، وبعدين بتاخد ال address المقابل

## ال C code

```c
FARPROC FindExport(HMODULE hModule, const char *funcName) {
    PBYTE base = (PBYTE)hModule;

    PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)base;
    PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)(base + dos->e_lfanew);
    PIMAGE_EXPORT_DIRECTORY exports = (PIMAGE_EXPORT_DIRECTORY)(
        base + nt->OptionalHeader.DataDirectory[0].VirtualAddress);

    PDWORD names    = (PDWORD)(base + exports->AddressOfNames);
    PDWORD funcs    = (PDWORD)(base + exports->AddressOfFunctions);
    PWORD  ordinals = (PWORD)(base + exports->AddressOfNameOrdinals);

    for (DWORD i = 0; i < exports->NumberOfNames; i++) {
        char *name = (char *)(base + names[i]);
        if (strcmp(name, funcName) == 0) {
            return (FARPROC)(base + funcs[ordinals[i]]);
        }
    }
    return NULL;
}
```

ده بالظبط اللي `GetProcAddress` بتعمله جواها
 بس الفرق ان هنا مفيش اي API call كل الشغل يدوي

## API Hashing

في مشكلة في الكود اللي فوق: ال string `"GetProcAddress"` لازم تكون موجودة في ال binary عشان نعمل بيها ال comparison. لو حد عمل `strings` على ال binary هيلاقيها وهيفهم ايه اللي بيحصل

الحل: بدل ما تخزن ال string، خزن hash ليها. لف على ال export names وقارن ال hash مش ال string

```c
DWORD HashName(const char *name) {
    DWORD hash = 0;
    while (*name) {
        hash = ((hash >> 13) | (hash << 19));  // rotate right 13
        hash += *name;
        name++;
    }
    return hash;
}
```

ده ال ror13 hash. من اشهر ال hashing algorithms في ال shellcode. الرقم `0x7C0DFCAA` مثلا ممكن يكون hash لـ `"GetProcAddress"`. في ال binary مش هتلاقي اي string. هتلاقي بس comparison مع رقم

```asm
; بدل:
;   lea rdx, [rip+"GetProcAddress"]
;   call strcmp

; بتشوف:
    mov  ecx, [rsi]              ; اقرأ اول char من ال export name
    ror  edx, 13                 ; rotate right 13
    add  edx, ecx                ; اضيف ال char
    ; ... loop ...
    cmp  edx, 0x7C0DFCAA         ; قارن ال hash
    jne  next_export
```

في ال debugger لما تشوف `ror` + `add` في loop وبعدها comparison مع constant، ده API hashing. ال constant هو ال hash. ال hash algorithm بيتعرف من ال rotation value (13 = ror13, الاشهر)

## ال Shellcode Chain الكاملة

ده اللي بيحصل لما shellcode بيشتغل:

```
1. gs:[0x60] → PEB
2. PEB.Ldr → InMemoryOrderModuleList
3. لف على ال list لحد ما تلاقي kernel32.dll
4. kernel32.dll.DllBase → PE headers → Export Directory
5. لف على ال exports
6. قارن ال hash بتاع كل export مع 0x7C0DFCAA (GetProcAddress)
7. لقيتها → دلوقتي عندك GetProcAddress address
8. GetProcAddress("LoadLibraryW") → عندك LoadLibraryW
9. LoadLibraryW("ws2_32.dll") → حمّلت ال networking DLL
10. GetProcAddress("WSAStartup"), GetProcAddress("connect"), ...
11. فتحت reverse shell
```

من سطر واحد (`mov rax, gs:[0x60]`) لحد reverse shell كامل. من غير import واحد في ال binary

## ليه ال EDR بيراقب ده

ال PEB walking pattern معروف ال EDR بيدور على:

**في ال static analysis**: ال bytes `65 48 8B 04 25 60 00 00 00` هي `mov rax, gs:[0x60]` في machine code
بعض ال scanners بتدور على ال pattern ده

**في ال dynamic analysis**: قراءة ال PEB.Ldr وبعدها parsing لل export table من كود مش معروف (مش ntdll، مش kernel32) ده signal عالي

**ال API hashing**: الـ `ror` + `add` loop مع comparison ضد constant معروف. في databases كاملة فيها ال hash values لكل الـ algorithms المشهورة (shellcode_hashes على GitHub)
تحط ال constant وتعرف اي function بيدور عليها

بس ال PEB نفسه مش monitored. مفيش hook ممكن يتحط على memory read. عشان كده لحد دلوقتي ال technique شغال. ال detection بيكون بعد ما ال shellcode يخلص ال resolving ويبدأ ينادي ال functions الحقيقية

## WinDbg

```
; شوف ال PEB
0: kd> !peb

; ال modules المحملة
0: kd> !peb @$peb
0: kd> dt nt!_PEB_LDR_DATA poi(@$peb+0x18)

; لف على ال InMemoryOrderModuleList
0: kd> !list -x "dt nt!_LDR_DATA_TABLE_ENTRY @$extret" poi(poi(@$peb+0x18)+0x20)

; BeingDebugged
0: kd> db @$peb+2 L1

; في x64dbg (user mode)
; بص على ال PEB address في ال TEB:
;   TEB address في Information tab
;   PEB = [TEB+0x60]
;   Ldr = [PEB+0x18]
```

## ال PEB و Process Injection

ال PEB walk مش بس بيخدم ال ransomware في تشفير الملفات
نفس ال technique بيفتح الباب لل process injection كمان

الفكرة: بعد ما تعمل resolve ل `GetProcAddress` و `LoadLibraryA` من ال PEB، تقدر تجيب APIs زي `OpenProcess` و `VirtualAllocEx` و `WriteProcessMemory` و `CreateRemoteThread`
 الاربعة دول كفاية تحقن كود في process تاني وتشغله

```
PEB walk → kernel32.dll → GetProcAddress
  → OpenProcess(target_pid)
  → VirtualAllocEx(RWX region في ال target)
  → WriteProcessMemory(shellcode في ال region)
  → CreateRemoteThread(شغّل ال shellcode)
```

وممكن تروح ابعد: بدل kernel32 APIs، تاخد ntdll.dll من نفس القايمة وتعمل resolve لل Nt functions مباشرة (`NtAllocateVirtualMemory`, `NtWriteVirtualMemory`, `NtCreateThreadEx`). كده بتتجاوز حتى ال hooks اللي ال EDR حاططها على kernel32 لان ntdll هي اللي بتنادي ال syscall فعلا

ال [`PEB_Walk.c`](../../codes/01-foundations/PEB_Walk.c) فيه الكود كامل شغال. بيعمل ال walk، بيلاقي kernel32 و ntdll، بيعمل resolve لكل ال APIs دي، وبيطبعلك ال addresses. اعمله compile وشغله وشوف ال output بنفسك:

```
cl.exe PEB_Walk.c /Fe:PEB_Walk.exe
```

في ال output هتشوف ال addresses بتاعت كل function اتعملها resolve، وفي الاخر verification ان ال `GetProcAddress` اللي جبناها من ال PEB هي نفسها اللي ال Import Table بتستخدمها

## ايه علاقة ده بال ransomware

ال advanced ransomware مش بيستخدم ال Import Table. ال imports بتاعته فاضية تقريبا. كل ال API resolution بيحصل عن طريق PEB walking + export parsing + API hashing

والموضوع مش بيوقف عند التشفير. نفس ال chain بتتستخدم في process injection (يحقن thread في process تاني)، في privilege escalation (يحمل APIs من advapi32 او ntdll)، وفي lateral movement (يحمل networking APIs من ws2_32). كل ده من نفس نقطة البداية: `gs:[0x60]`

لما تفتح sample ومش لاقي `BCryptEncrypt` ولا `FindFirstFileW` ولا `CreateFileW` في ال imports، بس الملف بيشفر ملفات وبيلف على directories، يبقى بيعمل كل ده manually. و ال PEB هو نقطة البداية

ده بيكمل على كل اللي اتكلمنا عنه:
- ال PE format (مقال 03) شرحلنا ال Export Directory
- ال Windows API (مقال 04) شرحلنا LoadLibrary و GetProcAddress
- ال assembly (مقال 05) شرحلنا ازاي نقرأ `call rax` و function pointers
- دلوقتي فهمنا ازاي ال address اللي في rax وصل هناك اصلا
