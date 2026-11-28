## x64 Assembly

لحد دلوقتي كنا بنكتب C وبنفهم ايه اللي بيحصل high level
  ال`CreateFileW` بتفتح ملف، `ReadFile` بتقرأ، `BCryptEncrypt` بتشفر. بس لما تفتح sample حقيقي في x64dbg مش هتلاقي C
  هتلاقي instructions ال CPU بيفهمها الكلام ده هو اللي ال compiler حول اليه الكود

المقال ده مش course في assembly انت مش محتاج تكتب assembly عشان تحلل ransomware. انت محتاج تقرأه تفتح debugger وتعرف: ال function دي بتتنادى ب ايه arguments؟ ال loop ده بيلف على ايه؟ ال condition ده بيتشيك على ايه؟

## ال Registers

ال CPU عنده 16 register عام على x64 كل واحد 64-bit (8 bytes). فكر فيهم ك variables ال CPU بيشتغل بيها. ال memory ابطأ بكتير ف ال compiler بيحاول يخلي الشغل كله في ال registers قد ما يقدر

اللي هيهمك وانت بتقرأ disassembly هم دول:

**RCX, RDX, R8, R9** هم ال arguments. لما function بتتنادى اول 4 arguments بيتحطوا فيهم بالترتيب ده. اي حاجة بعد كده بتروح على ال stack. هنشرح ده بالتفصيل في جزء ال calling convention

**RAX** هو ال return value دايما. بعد اي `call` القيمة اللي الـ function رجعتها هتلاقيها هنا

**RSP** بيشاور على top of stack. كل function بتحرك RSP عشان تحجز مساحة لل local variables بتاعتها وبترجعه قبل ما تخلص

**RBX, RSI, RDI, RBP, R12-R15** ال compiler بيستخدمهم لحاجات محتاج يفتكرها بعد function call. الـ called function لازم تحافظ عليهم (تحفظهم وترجعهم). لما تشوف `push rbx` في اول function و `pop rbx` في اخرها ده السبب

**R10, R11** ال function المتنادية حرة تخربهم. لو الـ compiler خزن حاجة فيهم قبل `call` القيمة ممكن تضيع

**RIP** العنوان بتاع ال instruction الحالية. مش بتعدله بايدك، الـ CPU بيغيره مع كل instruction

**RFLAGS** مش register عادي. ده flags بتتغير بعد كل عملية حسابية. لما تشوف `cmp` او `test` الحاجة الوحيدة اللي بتعملها هي انها بتغير ال flags دي، وال `jz` / `jnz` اللي بعدها بتقرأ ال flags عشان تقرر تقفز ولا لأ

كل register ممكن تستخدم جزء منه بس:

```
RAX  = 64-bit كامل
EAX  = اول 32-bit بس
AX   = اول 16-bit
AL   = اول 8-bit
AH   = تاني 8-bit (نادر استخدامه)
```

ليه ده مهم؟ لان لما تشوف `mov eax, 5` في ال debugger ده بيكتب في ال 32-bit السفلية من RAX وبيمسح الـ 32-bit العلوية (بيحطها صفر)
 ده x64 behavior مش bug. لو شفت `mov al, 5` ده بيكتب في اول byte بس والباقي زي ما هو

## ال Calling Convention

ده اهم جزء في المقال. لان من غيره مش هتفهم اي function call في الـ debugger

على Windows x64، اول 4 arguments بيتحطوا في registers بالترتيب ده:

```
Argument 1 → RCX
Argument 2 → RDX
Argument 3 → R8
Argument 4 → R9
```

لو في arguments اكتر من 4، الباقي بيتحط على ال stack

ال return value دايما في RAX

تعال نشوف ده عمليا في المقال اللي فات كتبنا:

```c
HANDLE hFile = CreateFileW(
    L"C:\\victim\\document.docx",   // arg 1 → RCX
    GENERIC_READ,                    // arg 2 → RDX
    FILE_SHARE_READ,                 // arg 3 → R8
    NULL,                            // arg 4 → R9
    OPEN_EXISTING,                   // arg 5 → stack
    FILE_FLAG_SEQUENTIAL_SCAN,       // arg 6 → stack
    NULL                             // arg 7 → stack
);
```

في ال debugger هتشوف حاجة زي كده:

```asm
lea  rcx, [rsp+0x60]          ; rcx = pointer لل path string
mov  edx, 0x80000000          ; rdx = GENERIC_READ
mov  r8d, 1                   ; r8  = FILE_SHARE_READ
xor  r9d, r9d                 ; r9  = NULL (0)
mov  dword [rsp+0x20], 3      ; stack arg 5 = OPEN_EXISTING
mov  dword [rsp+0x28], 0x8000000 ; stack arg 6 = FILE_FLAG_SEQUENTIAL_SCAN
mov  qword [rsp+0x30], 0      ; stack arg 7 = NULL
call kernel32!CreateFileW
; ال return value (ال handle) دلوقتي في RAX
```

خلي بالك من كذا حاجة:

ال `lea rcx, [rsp+0x60]` مش بتقرأ من ال memory.
ال  `lea` (Load Effective Address) بتحسب ال address وتحطه في ال register
 يعني rcx دلوقتي فيه pointer مش value ده فرق مهم بينها وبين `mov` اللي بتقرأ القيمة نفسها

ال `xor r9d, r9d` ده اسرع طريقة تحط صفر في register بدل `mov r9d, 0` (5 bytes)، `xor r9d, r9d` (3 bytes) بتعمل نفس الحاجة هتشوفها كتير جدا

ال arguments اللي بعد الرابع بتتحط على ال stack ابتداء من `[rsp+0x20]` ليه مش `[rsp+0]`؟ لان Windows x64 calling convention بيحجز 32 bytes (0x20) على ال stack ك "shadow space" حتى لو ال function مش بتستخدمهم
ده مكان ال function المتنادية ممكن تحفظ فيه ال register arguments لو محتاجة

بعد ال `call` ال return value في RAX. لو CreateFileW فشلت RAX = `0xFFFFFFFFFFFFFFFF` (INVALID_HANDLE_VALUE)في ال debugger هتشوف بعدها حاجة زي:

```asm
cmp  rax, -1               ; هل ال handle = INVALID_HANDLE_VALUE?
je   error_handler          ; لو اه، روح لل error handling
```

## ال Stack Frame

كل function بتتنادى بتعمل لنفسها "frame" على ال stack. ال stack بيكبر لتحت (من addresses كبيرة لصغيرة)

```
عناوين اعلى (ال caller)
┌────────────────────────────┐
│ return address              │  ← الـ call instruction حطته هنا
├────────────────────────────┤
│ shadow space (32 bytes)     │  ← محجوز لل callee
├────────────────────────────┤
│ local variables             │  ← المتغيرات بتاعت الـ function
├────────────────────────────┤
│ saved registers             │  ← registers الـ function محتاجة تحافظ عليهم
├────────────────────────────┤  ← RSP بيشاور هنا
عناوين اقل
```

في اول ال function هتشوف حاجة زي:

```asm
sub  rsp, 0x88              ; حجز مساحة على الـ stack لل local variables
mov  [rsp+0x78], rbx        ; حفظ rbx عشان هستخدمه وهرجعه قبل ما اخلص
mov  [rsp+0x70], rsi        ; حفظ rsi
```

وفي اخر ال function:

```asm
mov  rbx, [rsp+0x78]        ; رجع rbx زي ما كان
mov  rsi, [rsp+0x70]        ; رجع rsi
add  rsp, 0x88              ; فك المساحة اللي حجزتها
ret                          ; ارجع لل caller
```

ده مهم ليه؟ لان لما تشوف `[rsp+0x40]` في نص ال function ده local variable وانت محتاج تتبعه عشان تعرف ايه القيمة اللي جواه

## ال Instructions اللي هتشوفها كل يوم

مش محتاج تحفظ كل ال instruction set 90% من الكود اللي هتقراه في ال debugger بيستخدم نفس المجموعة الصغيرة

ال `mov` بتنسخ قيمة من مكان لمكان. لو في اقواس مربعة يبقى بتروح لل memory:

```asm
mov  rax, rcx              ; انسخ قيمة rcx في rax
mov  eax, [rcx]            ; اقرأ 4 bytes من العنوان اللي في rcx
mov  [rcx], eax            ; اكتب 4 bytes في العنوان اللي في rcx
```

ال `lea` شبه `mov` بس مش بتقرأ من ال memory بتحسب ال address وبس. `mov rax, [rcx+0x10]` بتروح تقرأ القيمة `lea rax, [rcx+0x10]` بتحسب `rcx+0x10` وتحطه في rax
 الفرق ده بيلخبط ناس كتير ال compiler بيستخدم `lea` كحاسبة: `lea rax, [rcx+rdx*4]` بتحسب `rcx + rdx*4` في instruction واحدة من غير ما تلمس ال memory

ال arithmetic عادي: `add`, `sub`, `imul`. ال bitwise: `and`, `or`, `xor`, `shr`, `shl`. اهم حاجة فيهم ان `xor eax, eax` هتشوفها في كل مكان. ده اسرع طريقة تحط صفر في register

```asm
xor  eax, eax              ; eax = 0
shr  rax, 12               ; rax / 4096 (shift right 12 bits)
and  rax, 0xFF             ; خلي اول byte بس والباقي صفر
```

ال comparison بتتعمل بـ `cmp` او `test` وبعدها jump شرطي:

```asm
cmp  eax, 3                ; قارن eax ب 3
je   somewhere             ; لو equal اقفز
jne  somewhere             ; لو مش equal اقفز
jg   somewhere             ; لو اكبر (signed)
ja   somewhere             ; لو اكبر (unsigned)
jmp  somewhere             ; اقفز دايما
```

`test rax, rax` هتشوفها كتير. ده check لو ال register = صفر. بتعمل AND وبتغير ال flags بس من غير ما تغير القيمة. الكود اللي بعدها غالبا `jz` (لو صفر) او `jnz` (لو مش صفر)

`call` بتدخل function (وبتحفظ ال return address على ال stack). `ret` بترجع منها

## ازاي Loop بيبان في ال debugger

ال encryption loop اللي كتبناه في المقال اللي فات:

```c
while (ReadFile(hSrc, plainBuf, CHUNK, &bytesRead, NULL) && bytesRead > 0) {
    BCryptEncrypt(hKey, plainBuf, bytesRead, ...);
    WriteFile(hDst, cipherBuf, cbCipher, ...);
}
```

في الـ debugger هتشوف pattern زي ده:

```asm
loop_start:
    ; ReadFile(hSrc, plainBuf, CHUNK, &bytesRead, NULL)
    mov  rcx, [rsp+0x48]          ; rcx = hSrc (ال handle)
    mov  rdx, rbx                  ; rdx = plainBuf
    mov  r8d, 0x10000              ; r8  = 65536 (CHUNK)
    lea  r9, [rsp+0x40]           ; r9  = &bytesRead
    mov  qword [rsp+0x20], 0      ; stack arg = NULL
    call kernel32!ReadFile

    test eax, eax                  ; هل ReadFile رجعت TRUE?
    jz   loop_end                  ; لو FALSE (فشل او خلص) اطلع

    mov  ecx, [rsp+0x40]          ; ecx = bytesRead
    test ecx, ecx                  ; هل bytesRead > 0?
    jz   loop_end                  ; لو صفر (خلص الملف) اطلع

    ; BCryptEncrypt(...)
    ; ... setup arguments ...
    call bcrypt!BCryptEncrypt

    ; WriteFile(...)
    ; ... setup arguments ...
    call kernel32!WriteFile

    jmp  loop_start                ; ارجع لاول الـ loop

loop_end:
```

ال pattern واضح: في `call` لل API ، بعدها `test` + `jz` ك check، وفي الاخر `jmp` بيرجعك لفوق كل while loop في C بيتحول للشكل ده

لما تشوف `jmp` بيرجع لعنوان اقل (اعلى في الكود) ده loop لما تشوف `jz` او `jnz` بتروح لعنوان اكبر (تحت) ده exit condition

## ازاي if/else بيبان

```c
if (hFile == INVALID_HANDLE_VALUE) {
    // error
} else {
    // success
}
```

```asm
    call kernel32!CreateFileW
    cmp  rax, -1               ; INVALID_HANDLE_VALUE
    jne  success_path          ; لو مش equal يبقى الـ handle صحيح

    ; error path هنا
    ; ...
    jmp  after_if              ; اقفز فوق الـ success path

success_path:
    ; success code هنا
    ; ...

after_if:
```

ال compiler ممكن يقلب ال condition بدل `je error` ممكن يعمل `jne success`
المعنى واحد بس الترتيب مختلف
اقرأ ال jump وفكر: "لو ال condition ده حصل، هروح فين؟"

## ال switch/case في ال debugger

ده مهم لل ransomware تحديدا
كتير من ال samples بيكون عندهم switch على ال file extension عشان يقرروا يشفروا الملف ولا لأ

```asm
    ; switch على قيمة في eax
    cmp  eax, 1
    je   case_1
    cmp  eax, 2
    je   case_2
    cmp  eax, 3
    je   case_3
    jmp  default_case
```

بعض ال compilers بتعمل jump table بدل chain من `cmp/je`
هتشوف حاجة زي:

```asm
    cmp  eax, 10               ; عدد ال cases
    ja   default_case           ; لو القيمة اكبر من 10، روح default
    lea  rcx, [rip+jump_table] ; عنوان ال jump table
    movsxd rax, [rcx+rax*4]    ; اقرأ ال offset من ال table
    add  rax, rcx              ; اضيف ال base
    jmp  rax                   ; اقفز لل case المناسب
```

ده بيبان معقد بس الفكرة بسيطة: بدل ما يقارن واحدة واحدة، بيستخدم القيمة ك index في table فيها عناوين كل case

## Patterns هتقابلها كتير

في حاجات هتشوفها متكررة في كل binary تقريبا

ال`rep movsb` بتنسخ ECX bytes من RSI ل RDI ده memcpy 
ال `rep stosb` بتملى ECX bytes عند RDI بالقيمة في AL ده memset

ال ransomware بيستخدم `rep stosb` مع `al = 0` عشان يمسح buffers بعد التشفير (SecureZeroMemory)

ال `call rax` او `call [rcx+0x18]` ده function pointer
ال malware حمل address ال function بـ GetProcAddress وحطه في register او في ال memory في ال debugger مش هتشوف اسم ال function عند ال `call` ده
محتاج تبص على قيمة rax وقتها عشان تعرف هيروح فين

كل function بتبدأ بـ `sub rsp, 0xNN` (حجز مساحة) وبتخلص بـ `add rsp, 0xNN` وبعدها `ret`
لما تضيع في الكود ومش عارف فين بداية ونهاية ال function، دور على ال pattern ده ممكن كمان تشوف `push rbp` في الاول و `pop rbp` في الاخر بس مش دايما

## جربها على notepad

افتح x64dbg في ال lab VM وشغل notepad.exe تحته روح ل Symbols tab ودور على `kernel32.dll` وحط breakpoint على `CreateFileW` اضغط F9 (Run)

لما يقف على ال breakpoint بص على ال registers
ال RCX فيه ال file path (right-click عليه → Follow in Dump هيوريك ال string)
ال  RDX فيه ال access flags
ال R8 ال share mode
ال R9 ال security attributes
ده بالظبط ال 4 arguments الاولانيين زي ما شرحنا

اعمل Step Over (F8) عشان ال function تخلص وبص على RAX
لو فيه handle يبقى الملف اتفتح لو `0xFFFFFFFFFFFFFFFF` يبقى فشل

نفس الخطوات دي هتعملها على ransomware sample
الفرق ان بدل notepad هتفتح ال sample وبدل CreateFileW بتاعت ملف عادي هتشوف CreateFileW وهي بتفتح ملف الضحية عشان تشفره

## ليه ده مهم لل ransomware

في مقال ال PE اتكلمنا ان ال malware الذكي بيخبي ال imports بـ LoadLibrary و GetProcAddress
يعني لما تفتح ال sample مش هتلاقي `BCryptEncrypt` في ال import table هتلاقي بس `LoadLibraryW` و `GetProcAddress`

الطريقة الوحيدة تعرف ال sample بيعمل ايه هي انك تقرأ ال assembly:

```asm
lea  rdx, [rip+0x1234]        ; rdx = "BCryptEncrypt" (string)
mov  rcx, rdi                  ; rcx = handle ل bcrypt.dll
call kernel32!GetProcAddress   ; rax = address بتاعت BCryptEncrypt
mov  [rsp+0x60], rax           ; خزن الـ address

; ... بعدين ...

mov  rcx, r15                  ; argument 1
mov  rdx, rbx                  ; argument 2
; ...
call [rsp+0x60]                ; نادي BCryptEncrypt من غير ما اسمها يظهر
```

من غير ما تقرأ ال assembly مش هتعرف ان `call [rsp+0x60]` ده في الحقيقة BCryptEncrypt
ده الفرق بين static analysis (بتبص على ال imports وخلاص) و dynamic analysis بتشغل وبتdebug