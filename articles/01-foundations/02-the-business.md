## ال Ransomware كبزنس

قبل ما ندخل في الكود والتقنيات، لازم تفهم حاجة: ال ransomware مش هاكر واحد قاعد في اوضته بيكتب كود. دي صناعة كاملة، فيها ناس بتطور، ناس بتبيع access، ناس بتفاوض الضحايا، وناس شغلها بس تغسل الفلوس

الموضوع اتحول من script kiddies لشركات بتشتغل بنظام subscription

## ازاي البزنس ده ماشي

ال model اللي ماشي من 2019 وطالع اسمه Ransomware-as-a-Service RaaS

الفكرة زي اي SaaS بالظبط بس في الجريمة:

**الفريق الاساسي (Core Developers)**
بيكتبوا ال malware، بيشغلوا ال infrastructure (servers, negotiation portals, leak sites)، بيعملوا updates للكود عشان يفضل يعدي من ال AV

**ال Affiliates (المنفذين)**
بيشتروا او بيأجروا access لل ransomware. هم اللي بيعملوا الاختراق الفعلي: يلاقوا target، يدخلوا، يتحركوا جوا الشبكة، وفي الاخر ينشروا ال ransomware

**تقسيم الفلوس:** ال affiliate بياخد 70-80% وال core team بياخد 20-30%

ده معناه ان واحد مهاراته التقنية متوسطة يقدر ينفذ هجمة ransomware على شركة كبيرة، لان الكود والبنية التحتية جاهزين. هو بس محتاج يلاقي طريقة يدخل بيها

## مين بيعمل ايه

| الدور                  | شغله                              |
| ---------------------- | --------------------------------- |
| Core Developers        | يكتبوا ال malware ويعملوله update |
| Affiliates             | ينفذوا الهجمات                    |
| Initial Access Brokers | يبيعوا access لشبكات مخترقة       |
| Negotiators            | يتفاوضوا مع الضحايا على الفدية    |
| Money Launderers       | يغسلوا ال crypto                  |

## ال Initial Access

ال affiliates مش بيكتبوا exploits بنفسهم غالبا. بيشتروا access من ناس تانية (Initial Access Brokers) او بيستخدموا طرق معروفة:

**Phishing** :
 الاكتر انتشارا ايميل فيه attachment او لينك، الضحية بيفتح، بيتنزل loader، ال loader بينزل C2 beacon، ومن هناك بيتحركوا لحد ما يوصلوا Domain Admin وينشروا ال ransomware على كل الاجهزة

**RDP مفتوح على النت :** 
 بيعملوا brute force او بيستخدموا credentials مسروقة من data breaches. بمجرد ما يدخلوا بيقفلوا ال MFA ويسطبوا remote access tools زي AnyDesk كـ backdoor

**ثغرات في ال VPN وال perimeter :**
  Citrix Bleed، SonicWall، Cisco ASA
 كل ما طلعت ثغرة جديدة في VPN product، ال ransomware groups بتستغلها في ايام

**Supply chain** :
الاخطر: REvil اخترقوا Kaseya (IT management software) ومن خلالها وصلوا ل 1500 شركة في هجمة واحدة

## مش بس تشفير

في الاول (2013-2018) ال ransomware كان بسيط: شفر الملفات واطلب فدية مقابل المفتاح. لو عند الضحية backup يرجعه ويمشي

في 2019 مجموعة Maze غيرت اللعبة: قبل ما تشفر، بتسرق الداتا الاول

ده اسمه **Double Extortion :** الضحية بيدفع مرتين:
1. عشان يفك التشفير
2. عشان الداتا المسروقة متتنشرش

كده حتى لو عندك backup، لسه عندك مشكلة. الداتا اللي اتسرقت ممكن يكون فيها بيانات عملاء، عقود، حاجات ال compliance بتجبرك تبلغ عنها

بعض ال groups بتعمل Triple Extortion: تشفير + سرقة + DDoS على الموقع
وفي اللي بيتواصلوا مع عملاء الضحية مباشرة عشان يزودوا الضغط

## الارقام

ارقام 2023 (من Coveware و Chainalysis):

- **29%** من الضحايا بيدفعوا (كانت 46% في 2019)
- **متوسط الدفع:** ~$568,000
- **اجمالي اللي اتدفع في 2023:** ~$1.1 billion رقم قياسي
- **20%** من اللي دفعوا، الداتا بتاعتهم اتنشرت برضو

ال demands بتختلف حسب الحجم:

| الهدف           | المبلغ المطلوب                   |
| --------------- | -------------------------------- |
| افراد           | $300 ~ $2,000                    |
| شركة صغيرة      | $5,000 ~ $50,000                 |
| شركة متوسطة     | $100K ~ $1M                      |
| شركة كبيرة      | $1M ~ $25M                       |
| بنية تحتية حرجة | $5M+ (REvil طلبت $70M من Kaseya) |

## الاسامي الكبيرة

**LockBit :**
اكبر affiliate network، ضربوا اكتر من 2000 ضحية. اسرع encryption speed وقت ما نزلوا. عملوا حاجة محدش عملها قبل كده: bug bounty program لل ransomware بتاعهم

**BlackCat / ALPHV :** 
اول ransomware كبير مكتوب ب Rust. Cross-platform (Windows, Linux, ESXi). ضربوا MGM Resorts ($100M+ خسائر) 
و Change Healthcare ($22M فدية). عملوا exit scam بعد ما قبضوا الفلوس وسابوا ال affiliate من غير حاجة

**Clop :**
بيركزوا على zero-day vulnerabilities في file transfer software. استغلوا ثغرة MOVEit في 2023 وضربوا اكتر من 2000 منظمة في campaign واحدة، من ضمنهم BBC و British Airways وجهات حكومية امريكية

**Conti :**  
بعد ما اعلنوا تأييدهم لروسيا في حرب اوكرانيا، واحد من جواهم سرب ال source code كله. الكود ده بقى متاح لاي حد، ومنه طلعت groups جديدة

## هجمات غيرت الصورة

**Colonial Pipeline (2021) :**   DarkSide 
 دخلوا عن طريق VPN credential مسروق (مكانش عليه MFA). النتيجة: اكبر pipeline وقود في امريكا وقف. الشركة دفعت $4.4M. ال FBI رجعوا جزء كبير من الفلوس بعدين

الحاجة المهمة: ال malware ماعملش حاجة في ال pipeline systems نفسها
الشركة وقفت العمليات كـ precaution لان مكانوش متأكدين لو ال malware وصل لل OT network ولا لا

**Kaseya (2021) :**         REvil
 استغلوا zero-day في IT management software. من خلال 60 MSP وصلوا ل 1500 شركة. طلبوا $70M. ال FBI جابوا ال decryption key

**Change Healthcare (2024) :**   BlackCat 

دخلوا عن طريق Citrix بدون MFA. عطلوا prescription processing ل 6000+ صيدلية. الشركة دفعت $22M. بعدها BlackCat اخدوا الفلوس وقفلوا. ال affiliate مشافش حاجة

## ليه ده مهم لينا

مش عشان نحفظ اسامي groups. الهدف انك تفهم:

- **ال attack chain :** 
   ايه الخطوات من اول الدخول لحد التشفير. كل خطوة هندرسها بالكود
   
- **ليه التصميم بالشكل ده :** 
   ال hybrid encryption مش اختيار عشوائي، ده حل لمشكلة حقيقية في ال key management. ال double extortion مش بس greedy، ده رد على ان الناس بقت بتعمل backup
   
- **ايه اللي الـ defender بيدور عليه :**
   كل technique ليها detection strategy. لما نبني ال locker هنبني ال detection جنبها

**"المقال الجاي بنفتح exe ونبص جواه byte byte"**
