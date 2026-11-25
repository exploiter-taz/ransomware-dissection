## ليه ransomware

الموضوع أكبر بكتير من "برنامج بيشفر ملفات" لما بتقعد تفهم ransomware فعلا بتلاقي نفسك داخل في كل حاجة: ازاي Windows بيدير ال processes وال memory، التشفير وليه بيستخدموا AES مع RSA مش واحد منهم بس، ازاي الملفات بتتلف على ال disk، ازاي بيستخبى من ال EDR، ازاي بيكلم ال attacker. وفي الآخر ازاي تكتشفه وتوقفه

لو فهمت ransomware كويس هتلاقي نفسك اتعلمت نص ال security في السكة

## شكل الدروس من جوه

خليني أديك أمثلة

مثلا التشفير مش هنقف عند "بيستخدم AES" هنفهم ليه AES لوحده مش كافي وليه RSA لوحده بطيء وازاي الاتنين بيتجمعوا في hybrid scheme. هنشوف ال footer اللي بيتحط آخر كل ملف مشفر (288 bytes فيهم ال key المشفر وال IV وحجم الملف الأصلي) وهنكتب الكود اللي بيعمل ده

الarchitecture بقى: هنفتح main function بتاعت locker كامل
9 مراحل مرتبة ومش عشوائية
أول حاجة بيتأكد إنه في lab. بعدين anti-debug
بعدين privilege escalation
بعدين بيقتل processes زي SQL Server و Outlook عشان يفك الملفات اللي ماسكينها قبل ما يبدأ يشفر
بعدين يمسح ال Shadow Copies
كل step في مكانها لسبب وهنفهم ليه

ال evasion فيه 4 طرق process injection كل واحدة بالكود وبال detection بتاعتها

وعلى ناحية الdetection هنبني حاجات بإيدنا: honeypot files بأسماء ال ransomware يشفرها الأول فتلحق تكتشفه، entropy calculator، YARA rules

كل ده بالكود مفيش slides
## هتطلع بإيه

المفروض بعد السلسلة تقدر تمسك sample وتفهمه لوحدك
تعرف تحدد التشفير من ال binary. تفهم ليه LockBit سريع وليه BlackCat اتكتب ب Rust وليه Clop بطل يشفر واعتمد على سرقة الداتا
وتكتب detection rules بناء على فهمك مش بس indicators محفوظة

كل مقال بيشرح concept وبعدين implementation وبعدين هجوم وبعدين دفاع وبعدين الحدود. الكود كله في lab معزول، VM من غير network. الهدف الفهم

المقال الجاي هنجهز ال Lab env. الأدوات وال VM setup وازاي تعمل snapshots صح من بعده هنبدأ نبني
