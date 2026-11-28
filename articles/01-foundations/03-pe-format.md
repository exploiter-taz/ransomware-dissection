## ال PE Format

كل exe و dll و sys على Windows ليها نفس التركيبة:   Portable Executable. قبل ما تفتح sample في debugger او تبص على imports، لازم تفهم الملف نفسه متقسم ازاي

ال PE مش حاجة معقدة. هو مجموعة headers ورا بعض كل واحد فيهم بيقولك حاجة عن الملف، وبعدها ال sections اللي فيها الكود والداتا الفعلية

## الخريطة الكاملة

```
Offset 0x000  │ DOS Header (64 bytes)
              │ DOS Stub
              │
Offset varies │ PE Signature ("PE\0\0")
              │ COFF File Header (20 bytes)
              │ Optional Header (96–240 bytes)
              │ Data Directories (128 bytes)
              │
              │ Section Headers (40 bytes each)
              │   .text    ← الكود
              │   .rdata   ← strings و imports
              │   .data    ← variables
              │   .rsrc    ← resources
              │   .reloc   ← relocations
              │
              │ Section Data
              │   (الكود والداتا الفعلية)
```

كل ملف PE بيبدأ بال DOS Header وبينتهي بال sections. اللي بينهم هو ال metadata اللي بتوصفلك كل حاجة عن الملف

## DOS Header

اول 64 bytes في اي PE file:

```c
typedef struct _IMAGE_DOS_HEADER {
    WORD  e_magic;      // 0x00: "MZ" (0x5A4D)
    WORD  e_cblp;       // 0x02: bytes on last page
    WORD  e_cp;         // 0x04: pages in file
    WORD  e_crlc;       // 0x06: relocations
    WORD  e_cparhdr;    // 0x08: header size in paragraphs
    WORD  e_minalloc;   // 0x0A: minimum extra paragraphs
    WORD  e_maxalloc;   // 0x0C: maximum extra paragraphs
    WORD  e_ss;         // 0x0E: initial SS
    WORD  e_sp;         // 0x10: initial SP
    WORD  e_csum;       // 0x12: checksum
    WORD  e_ip;         // 0x14: initial IP
    WORD  e_cs;         // 0x16: initial CS
    WORD  e_lfarlc;     // 0x18: relocation table offset
    WORD  e_ovno;       // 0x1A: overlay number
    WORD  e_res[4];     // 0x1C: reserved
    WORD  e_oemid;      // 0x24: OEM identifier
    WORD  e_oeminfo;    // 0x26: OEM info
    WORD  e_res2[10];   // 0x28: reserved
    LONG  e_lfanew;     // 0x3C: offset to PE header ← most important field
} IMAGE_DOS_HEADER;
```

اغلب ال fields دي legacy من DOS ومش مهمة. اللي يهمك اتنين بس:

**`e_magic`** عند offset `0x00`
قيمته `4D 5A` يعني الحروف "MZ
لو فتحت اي exe في hex editor، اول حاجة هتشوفها هي MZ
 لو مش موجودة يبقى ده مش PE file

**`e_lfanew`** عند offset `0x3C` 
ده pointer بيقولك ال PE header الحقيقي فين
كل PE parser في الدنيا بيبدأ من هنا: يقرأ ال 4 bytes عند `0x3C` ويروح للمكان اللي بيشاوروا عليه

```
 00000000: 4D 5A 90 00 03 00 00 00  04 00 00 00 FF FF 00 00  MZ..............
 00000010: B8 00 00 00 00 00 00 00  40 00 00 00 00 00 00 00  ........@.......
 00000020: 00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00  ................
 00000030: 00 00 00 00 00 00 00 00  00 00 00 00 E8 00 00 00  ............→ 0xE8
                                                              ^^^^^^^^^^^ e_lfanew = 0xE8
 
PE header عند offset 0xE8
```

بين ال DOS header وبين ال PE header في حاجة اسمها DOS stub
ده برنامج DOS صغير كل شغله انه يطلع رسالة
 "This program cannot be run in DOS mode"
  لو حد حاول يشغل الملف على DOS مش مهم بالنسبالنا

## PE Signature و COFF Header

عند ال offset اللي `e_lfanew` بيشاور عليه هتلاقي 4 bytes: `50 45 00 00`
 يعني `"PE\0\0"` ده ال signature

بعده على طول ال COFF File Header. 20 bytes فيهم معلومات اساسية:

```c
typedef struct _IMAGE_FILE_HEADER {
    WORD  Machine;              // target architecture
    WORD  NumberOfSections;     // number of sections in file
    DWORD TimeDateStamp;        // compile time (Unix timestamp)
    DWORD PointerToSymbolTable; // usually 0
    DWORD NumberOfSymbols;      // usually 0
    WORD  SizeOfOptionalHeader; // size of Optional Header that follows
    WORD  Characteristics;      // file attribute flags (exe/dll/driver)
} IMAGE_FILE_HEADER;
```

**Machine** بيقولك الملف اتعمل لاي architecture:

| القيمة | المعنى |
|--------|--------|
| 0x014C | x86 (32-bit) |
| 0x8664 | x64 (AMD64) |
| 0xAA64 | ARM64 |

**TimeDateStamp :** 
وقت ال compile ك Unix timestamp. ممكن يساعدك تعرف ال sample اتعمل امتى، بس الرقم ده سهل التزوير. كتير من ال ransomware بتحط فيه صفر او رقم عشوائي عشان ميبقاش فيه attribution

**Characteristics :**  flags بتقولك الملف exe ولا dll ولا driver:

| Flag | القيمة | المعنى |
|------|--------|--------|
| IMAGE_FILE_EXECUTABLE_IMAGE | 0x0002 | الملف executable |
| IMAGE_FILE_DLL | 0x2000 | الملف DLL |
| IMAGE_FILE_LARGE_ADDRESS_AWARE | 0x0020 | يقدر يستخدم اكتر من 2GB |

## Optional Header

اسمه "optional" بس هو مش optional خالص لل executables
لازم يكون موجود و حجمه 112 bytes لل PE32+ (64-bit):

```c
typedef struct _IMAGE_OPTIONAL_HEADER64 {
    WORD  Magic;                    // 0x020B = PE32+, 0x010B = PE32
    BYTE  MajorLinkerVersion;
    BYTE  MinorLinkerVersion;
    DWORD SizeOfCode;               // total size of .text section
    DWORD SizeOfInitializedData;    // total size of .data/.rdata
    DWORD SizeOfUninitializedData;  // total size of .bss
    DWORD AddressOfEntryPoint;      // ← RVA of first executed instruction
    DWORD BaseOfCode;               // RVA of .text start

    ULONGLONG ImageBase;            // preferred load address (0x140000000 for x64)
    DWORD SectionAlignment;         // in-memory alignment (usually 0x1000)
    DWORD FileAlignment;            // on-disk alignment (usually 0x200)
    WORD  MajorOperatingSystemVersion;
    WORD  MinorOperatingSystemVersion;
    WORD  MajorImageVersion;
    WORD  MinorImageVersion;
    WORD  MajorSubsystemVersion;
    WORD  MinorSubsystemVersion;
    DWORD Win32VersionValue;        // reserved, must be 0
    DWORD SizeOfImage;              // total virtual size when loaded
    DWORD SizeOfHeaders;            // size of all headers combined
    DWORD CheckSum;                 // used by drivers and system files
    WORD  Subsystem;                // 2=GUI, 3=Console
    WORD  DllCharacteristics;       // ← security flags (ASLR, DEP, etc.)
    ULONGLONG SizeOfStackReserve;
    ULONGLONG SizeOfStackCommit;
    ULONGLONG SizeOfHeapReserve;
    ULONGLONG SizeOfHeapCommit;
    DWORD LoaderFlags;              // obsolete
    DWORD NumberOfRvaAndSizes;      // DataDirectory entry count (16)
    IMAGE_DATA_DIRECTORY DataDirectory[16];
} IMAGE_OPTIONAL_HEADER64;
```

اهم ال fields:

**AddressOfEntryPoint :** 
ال RVA (Relative Virtual Address) بتاع اول instruction هيتنفذ. لو الملف packed يبقى ده ال entry بتاع ال unpacker مش الكود الاصلي

**ImageBase :**
المكان اللي ال OS بيفضل يحمل فيه الملف في ال memory. لل x64 عادة `0x140000000`. بس لو ASLR متفعل (وده الغالب) ال OS بيحمله في مكان random

**Subsystem :**  
الملف GUI ولا Console:
- 2 = Windows GUI
- 3 = Console

**DllCharacteristics :**
  ده مهم جدا لل security:

| Flag | القيمة | المعنى |
|------|--------|--------|
| DYNAMIC_BASE | 0x0040 | ASLR متفعل |
| NX_COMPAT | 0x0100 | DEP متفعل (الداتا مش executable) |
| NO_SEH | 0x0400 | مفيش structured exception handling |
| HIGH_ENTROPY_VA | 0x0020 | ASLR بيستخدم address space اكبر |

لو لقيت sample مفيهوش ASLR ولا DEP، ده بيسهل ال exploitation. بعض ال ransomware بتشيلهم عمد عشان ال shellcode يشتغل من غير مشاكل

## ال Data Directories

في اخر ال Optional Header في array من 16 entry، كل واحدة بتشاور على structure مهم في الملف:

| Index | الاسم | ليه مهم |
|-------|-------|---------|
| 0 | Export Directory | ال functions اللي الملف بيعملها export (في ال DLLs) |
| 1 | Import Directory | **كل ال DLLs وال functions اللي الملف بيستخدمها** |
| 2 | Resource Directory | الحاجات المدفونة جوا الملف: icons, strings, ransom notes |
| 4 | Certificate Directory | Authenticode signature |
| 5 | Base Relocation | الملف يقدر يتحمل في اي address |
| 9 | TLS Directory | **callbacks بتتنفذ قبل ال entry point** |
| 12 | IAT | ال Import Address Table |

ال Import Directory وال TLS هم الاهم لل malware analysis. هنتكلم عنهم بالتفصيل

## ال Sections

بعد ال headers بتيجي ال sections
 الحاجات الفعلية اللي الملف بيشتغل بيها

كل section ليها header بيوصفها (40 bytes):

```c
typedef struct _IMAGE_SECTION_HEADER {
    BYTE  Name[8];              // section name (null-padded, not null-terminated)
    union {
        DWORD PhysicalAddress;
        DWORD VirtualSize;      // actual used size in memory
    } Misc;
    DWORD VirtualAddress;       // RVA where section is mapped in memory
    DWORD SizeOfRawData;        // size on disk (file-aligned)
    DWORD PointerToRawData;     // file offset where raw data starts
    DWORD PointerToRelocations; // usually 0 for executables
    DWORD PointerToLinenumbers; // usually 0
    WORD  NumberOfRelocations;  // usually 0
    WORD  NumberOfLinenumbers;  // usually 0
    DWORD Characteristics;      // ← memory permissions: read/write/execute
} IMAGE_SECTION_HEADER;
```

لاحظ ان كل section ليها عنوانين: `PointerToRawData` اللي هو بيقول         (فين على ال disk) و `VirtualAddress` (فين في ال memory). ده لان الملف على ال disk شكله مختلف عن شكله وهو شغال في ال RAM. ال loader هو اللي بيعمل التحويل ده وده اللي هنفهمه دلوقتي

| Section | فيها ايه | ال permissions الطبيعية |
|---------|----------|------------------------|
| `.text` | الكود (ال instructions) | Execute + Read |
| `.rdata` | read-only data: strings, import tables | Read |
| `.data` | متغيرات global | Read + Write |
| `.rsrc` | resources: icons, embedded data | Read |
| `.reloc` | relocation info | Read |

### ايه اللي يشد انتباهك

**اسم section غريب.** لو بدل `.text` و `.rdata` لقيت sections اسمها `UPX0` او `.themida` او اي اسم مش standard، الملف غالبا packed او محمي

**section عندها Execute + Write.** ده red flag كبير. الكود الطبيعي بيكون execute + read بس. لو section عندها write كمان، يبقى الكود بيعدل في نفسه وهو شغال. ده سلوك packers والـ self-decrypting malware

**الفرق بين VirtualSize و SizeOfRawData.** لو ال VirtualSize اكبر بكتير من ال SizeOfRawData، في داتا بتتكون في ال memory مش موجودة على ال disk. ده ممكن يكون unpacking

**Entropy عالي.** لو section عندها entropy قريب من 8 (ال maximum)، المحتوى مشفر او مضغوط. الكود العادي entropy بتاعه بين 5 و 6

### RVA و File Offset

هتقابل كلمة RVA كتير. RVA = Relative Virtual Address
يعني المكان في ال memory بالنسبة لل ImageBase. بس انت عاوز تلاقي الحاجة على ال disk. التحويل:

```
File Offset = PointerToRawData + (RVA - VirtualAddress)
```

مثال: section عندها VirtualAddress = 0x1000 و PointerToRawData = 0x400. عاوز تروح لل RVA 0x1500:

```
File Offset = 0x400 + (0x1500 - 0x1000) = 0x900
```

ده بتعمله يدوي في ال hex editor. في ال tools زي PE-bear بتحسبهالك

## من ال disk لل RAM موضوع ال Windows Loader

ده الجزء اللي بيربط كل اللي فات ببعضه

لما تعمل double-click على exe، مش بيتحمل في ال memory زي ما هو على ال disk. ال Windows loader (ntdll!LdrpLoadDll) بيقرأ ال PE headers وبيبني صورة جديدة تماما في ال RAM
الملف على ال disk هو مجرد وصفة ال loader هو اللي بيطبخ

### الخطوات بالترتيب

**1. اقرأ ال headers وقرر فين هحط الملف**

ال loader بيفتح الملف وبيقرأ ال DOS Header، يتبع `e_lfanew` لل PE header، ويبص على `ImageBase` في ال Optional Header
ده المكان اللي الملف "بيتمنى" يتحمل فيه

لل exe العادي 64-bit، ال ImageBase بيكون `0x140000000`. بس ال loader مش ملزم يحترم الرغبة دي. لو ASLR متفعل (وده default في اي حاجة modern)، ال loader بيختار address عشوائي وبيحمل الملف هناك

لو ال address اتغير عن ال ImageBase الاصلي، كل ال addresses المطلقة في الكود محتاجة تتعدل. هنا بييجي دور ال `.reloc` sectionفيها قايمة بكل ال addresses اللي محتاجة تتصلح
 ال loader بيحسب الفرق (delta) ويعدلهم واحد واحد

**2. انسخ كل section في مكانها الصح**

هنا بقى الفرق بين ال disk وال memory يبان

على ال disk كل section بتبدأ على حدود `FileAlignment` 
(غالبا 512 bytes = 0x200)
 في ال memory كل section بتبدأ على حدود `SectionAlignment` (غالبا 4096 bytes = 0x1000 صفحة memory كاملة)

```
على ال Disk:                      في ال Memory:
                                   
Headers    [0x000 - 0x1FF]         Headers    [0x140000000 - 0x140000FFF]
.text      [0x200 - 0x7FF]         .text      [0x140001000 - 0x140001FFF]
.rdata     [0x800 - 0xBFF]         .rdata     [0x140002000 - 0x140002FFF]
.data      [0xC00 - 0xDFF]         .data      [0x140003000 - 0x140003FFF]
                                   
FileAlignment = 0x200              SectionAlignment = 0x1000
(كل section على حدود 512)          (كل section على حدود 4096)
```

ال loader بياخد كل section من ال `PointerToRawData` بتاعها على ال disk وبينسخها لل `VirtualAddress` بتاعها في ال memory. لو `VirtualSize` اكبر من `SizeOfRawData`، الباقي بيتملى اصفار. ده لل uninitialized data زي `.bss`

**3. حط ال permissions**

بعد ما كل section في مكانها، ال loader بيحط ال memory permissions حسب ال `Characteristics` field:

- `.text` بتاخد Execute + Read الكود يتنفذ ويتقرأ بس
- `.rdata` بتاخد Read بس محدش يقدر يعدل فيها
- `.data` بتاخد Read + Write المتغيرات بتتعدل

ده مهم لل security. لو حاول الكود يكتب في `.text` (يعني يعدل في نفسه)، ال CPU بيرمي access violation. ولو حاول ينفذ كود من `.data` وال DEP متفعل، برضو access violation

عشان كده ال process injection بتحتاج `VirtualAllocEx` مع `PAGE_EXECUTE_READWRITE` عشان تعمل memory جديد فيه write وexecute مع بعض، لان ال sections العادية مش بتسمح بكده

**4. حل ال imports**

ال loader بيقرأ ال Import Directory وبيمشي على كل DLL الملف محتاجه:
- يحمل ال DLL في ال memory (لو مش محمل)
- يدور على كل function name في ال DLL
- يحط address ال function في ال IAT

بعد الخطوة دي، لما الكود يعمل `call [IAT_entry]`، بيروح لل function مباشرة

**5. شغل ال TLS callbacks وبعدين ال entry point**

لو في TLS callbacks مسجلة، بتتنفذ الاول قبل اي حاجة تانية. ده المكان اللي ال malware بيحب يخبي فيه ال anti-debug checks

بعد كده ال loader بيروح لل `AddressOfEntryPoint` ويبدأ ينفذ الكود الحقيقي

### ليه ده مهم

كل field في ال PE headers اللي شرحناها فوق بيتحول لقرار حقيقي من ال loader:

| ال field | ال loader بيعمل بيه ايه |
|----------|------------------------|
| ImageBase | يحاول يحمل الملف هناك (ASLR بيغيره) |
| SectionAlignment | يحط كل section على حدود الرقم ده |
| FileAlignment | يقرأ ال sections من ال disk بال alignment ده |
| AddressOfEntryPoint | يبدأ تنفيذ الكود من هناك |
| DllCharacteristics | يقرر لو ASLR / DEP / SEH متفعلين |
| Import Directory | يحمل ال DLLs ويملى ال IAT |
| Relocation Directory | يصلح ال addresses لو ال ImageBase اتغير |
| TLS Directory | يشغل ال callbacks قبل ال entry point |

لما تكون فاهم الكلام ده، اي وقت تفتح debugger وتشوف الملف في ال memory، هتفهم ليه ال addresses مختلفة عن اللي في ال hex editor، ليه ال sections متباعدة، وليه ال imports اتحولت من اسامي لارقام

## ال Import Table اهم حاجة في ال analysis

ال Import Directory بتقولك الملف بيستخدم ايه من Windows. لما تفتح sample اول حاجة تبصلها هي ال imports

الفكرة: الملف بيقول "انا محتاج `CreateFileW` من `kernel32.dll`". لما Windows يحمل الملف بيدور على الـ function دي وبيحط ال address بتاعها في ال IAT

### ال imports اللي بتقولك ان ال sample ransomware

**Cryptographic:**
```
bcrypt.dll:
  BCryptOpenAlgorithmProvider
  BCryptGenerateSymmetricKey
  BCryptEncrypt
  BCryptGenRandom
```

**File System:**
```
kernel32.dll:
  FindFirstFileW / FindNextFileW     ← directory traversal
  CreateFileW                         ← file access
  ReadFile / WriteFile                ← encryption loop
  MoveFileExW                         ← rename بعد التشفير
```

**Volume Shadow Copies:**
```
ole32.dll:
  CoCreateInstance                    ← COM interface لمسح ال VSS
```

**Network:**
```
winhttp.dll:
  WinHttpOpen / WinHttpSendRequest   ← C2 communication
```

لو لقيت sample فيه bcrypt + FindFirstFile + WinHttp، احتمال كبير ده ransomware

بس خد بالك: مش كل ال imports بتبان في ال Import Table. ال malware الذكي بيستخدم `LoadLibrary` و `GetProcAddress` عشان يحمل ال functions وقت ال runtime. كده مش بتظهر في ال static imports. ده هنتكلم عنه بالتفصيل لما نوصل لموضوع API hashing

## TLS Callbacks اللي بيحصل قبل main

TLS = Thread Local Storage. في ال PE format تقدر تسجل callback functions بتتنفذ قبل ال entry point
 يعني قبل اي debugger يقدر يمسك الكود

```c
VOID NTAPI TlsCallback(PVOID DllHandle, DWORD Reason, PVOID Reserved);
```

ال ransomware وال packers بيحبوا يستخدموا TLS callbacks عشان:

1. يعملوا anti-debug check قبل ما ال debugger ينتبه
2. يفكوا تشفير الكود الحقيقي في ال memory
3. يتأكدوا ان ال VM مش موجودة قبل ما يشغلوا الكود الخطير

في x64dbg: Debug → Options → Events → فعل "TLS Callback" عشان يوقف عندها

لما تحلل sample وملقتش حاجة مهمة عند ال entry point، ارجع بص على ال TLS callbacks. ممكن الكود الحقيقي يكون هناك

## ال Resources الحاجات المدفونة

ال `.rsrc` section فيها embedded data: icons, bitmaps, strings, وحاجات تانية الملف محتاجها

ال ransomware بيستخدم ال resources عشان يخبي:
- **الـ ransom note** النص اللي بيظهر للضحية
- **الـ wallpaper** صورة بتتحط background بعد التشفير
- **ال config** JSON او binary config فيه اسامي ال extensions المستهدفة
- **الـ RSA public key** مفتاح التشفير بتاع ال attacker

## تطبيق عملي: Python + pefile

```python
import pefile

pe = pefile.PE("sample.exe")

# DOS Header
print(f"e_lfanew: {hex(pe.DOS_HEADER.e_lfanew)}")

# File Header
print(f"Machine: {hex(pe.FILE_HEADER.Machine)}")
print(f"Sections: {pe.FILE_HEADER.NumberOfSections}")

# Optional Header
print(f"Entry Point: {hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint)}")
print(f"ImageBase: {hex(pe.OPTIONAL_HEADER.ImageBase)}")

# Sections
print("\nSections:")
for s in pe.sections:
    name = s.Name.decode(errors='replace').strip('\x00')
    entropy = s.get_entropy()
    chars = hex(s.Characteristics)
    print(f"  {name:10} entropy={entropy:.2f}  chars={chars}")

# Imports
print("\nImports:")
if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        dll = entry.dll.decode(errors='replace')
        funcs = [i.name.decode(errors='replace') for i in entry.imports if i.name]
        print(f"  {dll}: {', '.join(funcs[:5])}")
        if len(funcs) > 5:
            print(f"    ... +{len(funcs)-5} more")
```

شغل الكود ده على notepad.exe الاول عشان تشوف PE عادي شكله ايه. بعد كده شغله على sample في ال lab وقارن الفرق

## تطبيق عملي: PE-bear

PE-bear بتفتحلك كل ال headers في GUI واضح:

1. افتح PE-bear في ال lab VM
2. اسحب اي exe عليه
3. في ال General tab هتلاقي ال headers كلها
4. في ال Sections tab بص على ال entropy وال permissions
5. في ال Imports tab شوف كل ال DLLs وال functions

جرب على notepad.exe الاول
بعدين لما يبقى عندنا samples هنرجع هنا ونقارن

## ليه ده مهم لل ransomware

كل حاجة هنعملها في السلسلة دي بتبدأ من ال PE:

- ال imports بتقولك ال sample بيعمل ايه (تشفير؟ network؟ process injection?)
- ال sections بتقولك لو الملف packed ولا لأ
- ال entry point بيقولك الكود بيبدأ منين
- ال TLS callbacks ممكن تكون فيها anti-analysis
- ال resources ممكن يكون فيها ال config او الـ ransom note

اي وقت تقابل فيه sample جديد، اول حاجة تعملها: تفتحه في PE-bear وتبص على ال imports وال sections. ده بيديك فكرة عن ال sample قبل ما تشغله
