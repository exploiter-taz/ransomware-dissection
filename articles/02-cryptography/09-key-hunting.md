## Key Hunting: فين تدور على المفتاح

المقال اللي فات شرح الغلطات اللي ال ransomware بيعملها. المقال ده بيحولها لشغل: لما تكون قدام machine اتشفرت، فين بالظبط تبص عشان تلاقي ال key material

## ال Memory

اول واهم مكان. ال encryption keys بتتولد في ال memory وبتفضل هناك لفترة. حتى بعد ما ال process يخلص، ال memory pages اللي كانت عنده بتفضل موجودة لحد ما process تاني يطلبها وال OS يديها ليه

### قبل ما ال Process يخلص

لو ال ransomware لسه شغال (ال encryption لسه بتحصل، او ال process لسه موجود بس خلص):

1. اعمل full memory dump بأسرع وقت. ال tool مش مهمة: WinDbg، ProcDump، Volatility (live acquisition)، او حتى Task Manager. الاهم ال سرعة

2. لو تقدر تعمل suspend لل process قبل ال dump ده افضل. ال process بيكون بيشفر ومع كل ملف بيخلص بيمسح ال key بتاعه (لو مكتوب صح). ال suspend بيوقف ال encryption وبيخلي ال keys اللي لسه في ال memory تفضل

3. لو مش قادر تعمل suspend: اعمل dump وخلاص. حتى partial keys احسن من ولا حاجة

### بعد ما ال Process يخلص

ال memory مش بتتصفر لما ال process يخلص. ال pages بترجع لل free list بس القيمة لسه فيها

**لو ال machine لسه شغالة ومحدش عمل reboot**: ال memory dump ممكن يلاقي ال keys. كل ما الوقت يعدي الاحتمال يقل (processes تانية بتاخد pages وبتكتب فوقها). بس ساعات ال keys بتفضل لايام

**لو ال machine اتعمل reboot**: على ال hardware الحديث ال memory بتتصفر في ال boot (Secure Boot). على ال hardware القديم ممكن ال data تفضل لدقائق (cold boot attack) بس ده impractical في معظم الحالات

**لو ال machine اتطفت**: نفس ال cold boot scenario. ال DRAM بيفقد ال data في ثواني لدقائق حسب الحرارة. مش practical route

### فين في ال Memory تبص

ال key مش label عليه "encryption key" في ال memory. بتدور على patterns:

**ال Heap**: ال keys غالبا بتتعمل malloc/HeapAlloc. بتدور في ال heap segments بتاعة ال ransomware process

**ال Stack**: لو ال key اتولد في local variable في function، بيكون على ال stack frame. بعد ما ال function ترجع ال stack frame بيتعمله pop بس ال data لسه في ال memory

**ال CryptoAPI structures**: على Windows، لو ال ransomware استخدم CryptGenKey / CryptImportKey، ال key بيتخزن في internal structures بتاعة ال CryptoAPI. ال structures ليها layout معروف وبتقدر تبحث عنهم بال pattern

**ال RSA key markers**: ال RSA private key في DER/PEM format بيبدأ بـ bytes معينة. ال ASN.1 header لل RSA private key بيبدأ بـ `30 82` متبوعة بال length. ممكن تعمل search لل pattern ده في ال memory dump

**ال AES key schedule**: ال AES بيعمل expand لل key (ال key schedule). ال expanded key حجمه اكبر من ال original key (176 bytes لل AES-128، 240 bytes لل AES-256). الاتنين في ال memory. ال expanded key ليه statistical properties معينة بتميزه عن random data

ال tool اسمها aeskeyfind بتعمل بالظبط كده: بتمشي على ال memory dump وبتدور على patterns اللي شكلها AES key schedule. بتطلع ال candidate keys وانت بتجربهم

### Volatility Framework

ال Volatility (الاصدار 2 او 3) هو ال standard لل memory forensics. ال plugins المهمة:

**windows.pslist / windows.psscan**: لستة ال processes. بتعرف ال PID بتاع ال ransomware

**windows.memmap / windows.vadinfo**: ال memory regions بتاعة process معين. بتعرف فين في ال memory تبص

**windows.dumpfiles**: بتطلع ال executables والDLLs من ال memory. ممكن تلاقي ال ransomware binary حتى لو اتمسح من ال disk

**yarascan**: بتعمل YARA scan على ال memory. لو عندك signature لل ransomware family بتلاقي ال process وال memory regions بتاعته

## ال Disk

### ال Key Files

بعض ال ransomware بيخزن ال key (او ال encrypted key) في ملف على ال disk:

**في ال Ransom Note**: بعض ال families بيحطوا ال victim public key (او ال encrypted session key) في ال ransom note نفسه ك base64 string

**في ملف منفصل**: بعض ال ransomware بيعمل ملف زي `key.dat` او `decrypt.key` في ال root directory او في %AppData%

**في ال Registry**: بعض ال families بيخزنوا ال key material في registry key، غالبا تحت HKCU\Software

**في ال file footer**: زي ما شرحنا في مقال ال hybrid encryption. ال encrypted per-file key بيكون في اخر الملف. ده مش ال key نفسه، ده ال key مشفر بال victim's public key. بس لو عندك ال private key تقدر تفكه

### ال Pagefile و ال Hibernation

ال Windows pagefile (pagefile.sys) هو ال virtual memory on disk. لما ال RAM بيمتلي ال OS بينقل pages من ال memory لل pagefile. لو ال encryption key كان في page اتنقلت لل disk قبل ما يتمسح من ال memory، ممكن يكون لسه في ال pagefile

ال hibernation file (hiberfil.sys) هو full memory dump بيتعمل لما ال machine تدخل hibernation. لو ال machine كانت في hibernation وقت ال encryption (او دخلت hibernation بعده بفترة قصيرة)، ال full memory state بيكون هنا

الاتنين compressed بس ال tools بتفهمهم. Volatility بيقرأ ال hibernation file. ال pagefile محتاج tools متخصصة بس ال concept واحد

### ال Deleted Files

لو ال ransomware عمل encryption in-place (فتح الملف، قرأ ال plaintext، كتب ال ciphertext مكانه) ال plaintext راح

بس بعض ال ransomware بيعمل encrypt-and-delete: بيعمل ملف جديد مشفر وبيمسح الاصلي. ال delete في ال filesystem معناه ان ال directory entry اتشال بس ال data لسه على ال disk sectors

ال file carving tools (Photorec، Foremost، Scalpel) بتدور على ال file headers في ال raw disk وبترجع الملفات الممسوحة. ده مش key recovery ده file recovery مباشرة

بعض ال ransomware عارف ال trick ده وبيعمل secure delete (بيكتب zeros فوق الملف الاصلي قبل ما يمسحه). بس ده بياخد وقت وبعضهم بيعمله لاول كذا MB بس

### Volume Shadow Copies

ال Windows Volume Shadow Copy Service (VSS) بيعمل snapshots لل volume على فترات. ال ransomware الذكي بيمسح ال shadow copies (عادة بـ `vssadmin delete shadows /all /quiet` او `wmic shadowcopy delete`)

بس ممكن ال ransomware يفشل يمسحها (محتاج admin privileges). او يمسحها بعد ال encryption (وده معناه ان ال shadow copy اللي اتعملت قبل ال encryption لسه فيها ال plaintext files). او يبقى في shadow copies على volume تاني

`vssadmin list shadows` بيوريك ال shadow copies الموجودة. `mklink /d` بيعمل symbolic link لل shadow copy عشان تبص فيها

## ال Network

### ال HTTP/DNS Logs

لو ال ransomware بعت ال key لل C2 server، ال key بيكون في ال network traffic

**Proxy logs**: لو ال organization عندها web proxy (Squid، ZScaler، etc)، كل ال HTTP requests logged. ال URL وال POST body ممكن يكون فيهم ال key

**DNS logs**: لو ال ransomware استخدم DNS exfiltration، ال DNS queries فيها ال key مقسم على كذا query. ال DNS server logs بتجمعهم

**PCAP**: لو في full packet capture (نادر بس بعض ال organizations بتعمله)، ال key في ال raw traffic. حتى لو HTTPS، لو ال organization بتعمل TLS inspection ال decrypted traffic logged

**IDS/IPS logs**: بعض ال IDS rules بتعمل alert على ransomware C2 traffic. ال alert ممكن يكون فيه ال packet content

### ال Timing

ال network evidence بيكون مفيد بس لو لاقيته. ال ransomware الحديث بيستخدم ECDH (مفيش key بيتبعت على ال network) او بيشفر ال key بال master public key قبل ما يبعته (ال encrypted key مش مفيد من غير ال master private)

بس ال ransomware القديم (2016-2018) كتير منه كان بيبعت ال key plaintext. لو ال incident قديم وعندك logs، ابحث

## ال Binary Analysis

### Static Analysis

لو عندك ال ransomware binary (من ال disk او من ال memory dump)، ال static analysis بيوريك:

**ال Crypto Constants**: كل cipher عنده constants معروفة. ال AES عنده ال S-Box (256 bytes بقيم محددة). ال ChaCha20 عنده "expand 32-byte k". ال SHA-256 عندها ال initial hash values

ال tool اسمها signsrch بتدور على ال crypto constants في binary. لو لاقيت AES S-Box عرفت ان ال binary بيستخدم AES. لو لاقيت "expand 32-byte k" عرفت ChaCha20

**ال API Calls**: على Windows، ال crypto APIs معروفة:
- CryptGenKey / CryptImportKey / CryptEncrypt (CryptoAPI)
- BCryptGenerateSymmetricKey / BCryptEncrypt (CNG)
- CryptGenRandom / BCryptGenRandom (random number generation)

في ال imports table بتاع ال PE بتشوف ايه ال APIs المستخدمة. لو مفيش crypto APIs ده معناه ال developer عمل implementation بنفسه (بشارة خير: غالبا فيه bugs)

**ال Hardcoded Keys**: بعض ال ransomware (خصوصا القديم) بيحط ال key في ال binary. اما hardcoded byte array او encoded string. ال strings analysis بيلاقيهم ساعات

### Dynamic Analysis

بتشغل ال ransomware في sandbox (VM) وبتراقب:

**API monitoring**: بتشوف ال crypto API calls بال parameters بتاعتها. لما ال ransomware يعمل CryptEncrypt بتشوف ال key handle. لو بيعمل ReadFile بعدها CryptEncrypt بعدها WriteFile عرفت ال encryption flow

**Memory breakpoints**: بتحط breakpoint على CryptGenRandom وبتشوف ال buffer اللي ال random bytes اتكتبت فيه. ده ممكن يكون ال key

**Network capture**: بتسجل كل ال traffic. لو بعت حاجة لل C2 بتشوفها

ال tools: x64dbg (debugger)، API Monitor، Wireshark، Procmon

## ال Priority

في incident حقيقي الوقت مش معاك. ال order المنطقي:

1. **ال memory dump اولا**. قبل اي حاجة تانية. ال memory بتتغير كل ثانية. كل process بيشتغل بيكتب فوق pages ممكن يكون فيها ال key. اعمل dump ومتلمسش ال machine

2. **ال disk image**. لو تقدر تعمل forensic image (bit-for-bit copy) اعملها. لو مش قادر (ال disk كبير، الوقت ضيق)، على الاقل اعمل copy لل pagefile.sys وال hiberfil.sys وال ransom notes وال registry hives

3. **ال network logs**. دول مش بيتغيروا (لو ال log rotation مش هتلفهم). ممكن تاخدهم بعدين بس خد نسخة

4. **ال binary analysis**. اخر حاجة عشان محتاجة وقت ومش بتتأثر بالوقت. ال binary هو هو النهاردة وبكرة

## متى ال Key Recovery مش Possible

في الصراحة: في ال ransomware المكتوب صح، ال key recovery مش ممكنة

لو ال ransomware:
- بيستخدم CSPRNG لل key generation
- بيعمل per-file keys
- بيمسح ال keys من ال memory بـ SecureZeroMemory
- بيستخدم ECDH (مفيش key على ال network)
- مش بيخزن ال key على ال disk
- بيمسح ال shadow copies

ال decryption بتعتمد على: ال attacker يسلم ال private key (بعد الدفع)، او ال law enforcement تاخد ال C2 server وتاخد ال keys (زي ما حصل مع Hive في يناير 2023)، او ال implementation فيه bug

ال bug هو ال hope الوحيد من الناحية التقنية. وعشان كده ال crypto analysis مهم: بتدور على ال bug مش بتكسر ال math

## الربط

المقال الاخير في ال module بيربط كل حاجة مع بعض: ال full analysis workflow من اول ما تستلم sample لحد ما تحدد لو في فرصة لل decryption ولا لا
