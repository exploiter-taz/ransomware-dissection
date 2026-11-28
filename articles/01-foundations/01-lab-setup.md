## جهز ال Lab بتاعك

قبل ما نبدأ نكتب كود أو نفتح sample، محتاج VM معزولة تماما عن كل حاجة. مفيش نت، مفيش shared folders، مفيش اي اتصال بجهازك الاساسي غير الشاشة

ده مش اختياري. الكود اللي هنشغله فعلا بيشفر ملفات. لو شغلته على جهازك الحقيقي أو على VM متوصلة بالنت أو ب shared folder، هتندم

## اللي هنبنيه

VM واحدة Windows 10 معزولة فيها كل حاجة: compiler عشان نكتب C، debugger عشان نفهم اللي بيحصل،
 وادوات analysis عشان نشوف ال behavior. مش محتاج اكتر من كده دلوقتي

لما نوصل لدروس ال C2 وال network traffic هنضيف VM تانية Linux عليها INetSim تعمل fake internet. بس ده بعيد، دلوقتي VM واحدة كفاية

## ال Hypervisor

VMware Workstation أو VirtualBox،
 الاتنين هيأدوا الغرض

VMware لو عندك license احسن شوية في ال snapshots والـ debugging. 

VirtualBox ببلاش وبيعمل كل اللي محتاجه

ال VM خليها:

|      | الحد الادنى | الافضل         |
| ---- | ----------- | -------------- |
| RAM  | 4 GB        | 8 GB           |
| CPU  | 2 cores     | 4 cores        |
| Disk | 60 GB       | 100 GB dynamic |

## الخطوة الاولى: عزل الشبكة

ده اهم step في الصفحة دي كلها

في VMware:
1. Edit → Virtual Network Editor → Add Network → VMnet2
2. النوع: Host-only
3. **شيل** علامة "Connect a host virtual adapter"
4. **شيل** علامة "Use local DHCP"

في VirtualBox:
1. VM Settings → Network → Adapter 1
2. Attached to: **Internal Network**
3. سمي النتورك زي ما تحب مثلا : `malware-lab`

بعد ما ال VM تboot، افتح CMD وجرب:

```
ping 8.8.8.8
```

لازم يفشل. لو نجح، الشبكة مش معزولة ومتكملش قبل ما تصلحها

## Windows 10 Setup

نزل ال ISO من Microsoft عادي. لما يسألك عن account اختار "I don't have internet" أو "Domain join instead" عشان تعمل local account

الباسورد خليه بسيط ده lab مش production

## اول حاجة بعد الSetup: اقفل Defender

Defender هيمسح كل حاجة هنكتبها. لازم يتقفل قبل ما نعمل اي حاجة تانية

اولا من ال
 GUI: Settings → Windows Security → Virus & threat protection → Tamper Protection → **Off**

بعدها افتح PowerShell ك Admin:

```powershell
Set-MpPreference -DisableRealtimeMonitoring $true
Set-MpPreference -DisableBehaviorMonitoring $true
Set-MpPreference -DisableIOAVProtection $true
Set-MpPreference -DisableScriptScanning $true
Set-MpPreference -DisableBlockAtFirstSeen $true
```

وعشان ميرجعش يشتغل لوحده:

```
reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows Defender" /v DisableAntiSpyware /t REG_DWORD /d 1 /f
```

اقفل ال Firewall كمان، مش محتاجينه في الـ lab:

```
netsh advfirewall set allprofiles state off
```

وقف Windows Update:

```
sc config wuauserv start= disabled
sc stop wuauserv
```

## الtools

فيه طريقتين: تنزل كل حاجة يدوي، أو تستخدم Flare-VM اللي بتنصب كل حاجة مرة واحدة

### الطريقة السريعة: Flare-VM

Flare-VM من Mandiant.
 بتنزل x64dbg و Ghidra و PE-bear و ProcMon و Wireshark وكل الادوات اللي هنحتاجها في command واحد

```powershell
Set-ExecutionPolicy Unrestricted -Force

(New-Object System.Net.WebClient).DownloadFile(
    "https://raw.githubusercontent.com/mandiant/flare-vm/main/install.ps1",
    "$env:USERPROFILE\Downloads\install.ps1"
)

cd $env:USERPROFILE\Downloads
.\install.ps1
```

بتاخد ساعة أو ساعتين. سيبها تخلص متقفلهاش

ملاحظة: Flare-VM محتاجة نت عشان تنزل الادوات. يعني قبل ما تنزلها، وصل ال VM بالنت مؤقتا بعد ما تخلص، ارجع اقفل النت تاني

### الطريقة اليدوية

لو حابب تنزل بنفسك أو مش عاوز تنزل كل الحاجات اللي Flare بتجيبها:

**Visual Studio 2022 Community** (ببلاش)
- نزله من microsoft
- اختار workload "Desktop development with C++"
- تأكد ان Windows SDK موجود
- بعد ما تتسطب افتح "x64 Native Tools Command Prompt" وجرب `cl` لو طلع version ال compiler شغال

**الادوات الاساسية اللي هنستخدمها:**

| الاداة          | بنعمل بيها ايه                          |
| --------------- | --------------------------------------- |
| x64dbg          | debugger لما نعوز نتتبع code وهو شغال   |
| Ghidra          | disassembler/decompiler (من NSA، ببلاش) |
| PE-bear         | نبص على structure ال PE file            |
| Process Monitor | نشوف كل file/registry operation بتحصل   |
| Process Hacker  | نشوف ال processes وال memory            |
| Wireshark       | نلقط network traffic                    |
| FLOSS           | نطلع strings حتى لو مشفرة               |

**Python 3** محتاجينه كمان:

```
pip install pefile yara-python pycryptodome capstone
```

## Snapshots

ده التاني في الاهمية بعد عزل الشبكة

الفكرة بسيطة: قبل ما تشغل اي حاجة ممكن تبوظ ال VM، تاخد snapshot. لو ال VM وقعت ترجع لل snapshot و تعمل revert في ثواني

ال tree بتاعك المفروض يبقى شكله كده:

```
Fresh Windows Install
  └── Defender disabled + network isolated
        └── Tools installed (Flare-VM أو يدوي)
              └── Pre-Detonation ← دي اللي بترجعلها كل مرة
                    ├── sample_A
                    └── sample_B
```

قبل ما تشغل اي sample جديد، ارجع لـPre-Detonation
متشغلش sample على VM اتشغل عليها sample تاني قبل كده

في VMware من ال command line:

```
vmrun snapshot "C:\VMs\Lab\x0x--" "Pre-Detonation"
vmrun revertToSnapshot "C:\VMs\Lab\x0x--" "Pre-Detonation"
```

أو من ال GUI عادي: VM → Snapshot → Take Snapshot

## اعمل folder structure

افتح CMD في ال VM:

```
mkdir C:\Analysis\Samples
mkdir C:\Analysis\Reports
mkdir C:\Analysis\PCAP
```

ال samples بتروح في Samples
 ال reports وال captures كل حاجة في مكانها

## تأكد ان كل حاجة شغالة

قبل ما تعمل ال snapshot الاخير، تأكد من كل حاجة:

1. `ping 8.8.8.8` → **يفشل** (الشبكة معزولة)
2. افتح x64dbg
3. افتح Ghidra
4. افتح PowerShell → `cl` يطلع الـ compiler version
5. `python --version` → يطلع رقم
6. افتح Process Monitor → يبدأ يلقط events

لو كل ده شغال، خد snapshot وسميه Pre-Detonation

بكده يا ريس عندك ال lab جاهزة