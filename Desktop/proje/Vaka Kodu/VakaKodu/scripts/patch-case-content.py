#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Normalize conversation titles and rewrite vaka-1 call/statement overlap."""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CASES_DIR = ROOT / "backend" / "src" / "data" / "cases"

TEFECİ_CALLS = [
    {
        "id": "phone-006-elif",
        "title": "GSM · 08 Kasım 2025, 18:00",
        "date": "08 Kasım 2025, 18:00",
        "duration": "1 dakika 48 saniye",
        "participants": ["Bilinmeyen Numara", "Elif Soykan"],
        "report": "",
        "messages": [
            {"sender": "Bilinmeyen Numara", "senderName": "Bilinmeyen", "text": "Elif Hanım. Sahte evraklarınız bizde. Polise gideriz, hapse girersiniz.", "time": "18:00"},
            {"sender": "Elif Soykan", "senderName": "Elif", "text": "Kimsiniz siz? Numaranız da çıkmıyor. Bir daha aramayın.", "time": "18:00"},
            {"sender": "Bilinmeyen Numara", "senderName": "Bilinmeyen", "text": "Belgeler duruyor. İsterseniz yarın müze kapısında konuşuruz.", "time": "18:01"},
            {"sender": "Elif Soykan", "senderName": "Elif", "text": "İftira atıyorsunuz. Benim dosyam yasal, Ziya Bey'in işleri de yasal. Avukatıma gidiyorum, sizi de şikayet ederim.", "time": "18:01"},
            {"sender": "Bilinmeyen Numara", "senderName": "Bilinmeyen", "text": "Gidin. Bakalım kim inanacak.", "time": "18:02"},
            {"sender": "Elif Soykan", "senderName": "Elif", "text": "Bu hattı kapatıyorum. Bir daha ararsanız kaydı savcılığa veririm.", "time": "18:02"},
        ],
    },
    {
        "id": "phone-006-sema",
        "title": "GSM · 08 Kasım 2025, 19:00",
        "date": "08 Kasım 2025, 19:00",
        "duration": "2 dakika 05 saniye",
        "participants": ["Bilinmeyen Numara", "Sema Karam"],
        "report": "",
        "messages": [
            {"sender": "Bilinmeyen Numara", "senderName": "Bilinmeyen", "text": "Sema Hanım. Burak ile ilişkiniz var. Bunu herkese söyleriz, rezil olursunuz.", "time": "19:00"},
            {"sender": "Sema Karam", "senderName": "Sema", "text": "Kim? Burak mı? Yeğenle mi tehdit ediyorsunuz beni?", "time": "19:00"},
            {"sender": "Bilinmeyen Numara", "senderName": "Bilinmeyen", "text": "Fotoğraflar duruyor. Yalıda herkes duysun isterseniz.", "time": "19:01"},
            {"sender": "Sema Karam", "senderName": "Sema", "text": "Dinleyin. Bu evde her gün birileri bir şey uyduruyor. Burak'la aram yok, olmayacak da. İsteyen konuşsun.", "time": "19:01"},
            {"sender": "Bilinmeyen Numara", "senderName": "Bilinmeyen", "text": "Umursamıyorsunuz yani.", "time": "19:02"},
            {"sender": "Sema Karam", "senderName": "Sema", "text": "Umursayacak halim yok. Akşam yemeğine geç kaldım. Bu numarayı kaydediyorum, bir daha aramayın.", "time": "19:02"},
        ],
    },
    {
        "id": "phone-006-serkan",
        "title": "GSM · 08 Kasım 2025, 19:30",
        "date": "08 Kasım 2025, 19:30",
        "duration": "2 dakika 40 saniye",
        "participants": ["Bilinmeyen Numara", "Serkan Yavuz"],
        "report": "",
        "messages": [
            {"sender": "Bilinmeyen Numara", "senderName": "Bilinmeyen", "text": "Serkan Bey. Fatma ile ilişkiniz var. Baro'ya gideriz, ruhsatınız biter.", "time": "19:30"},
            {"sender": "Serkan Yavuz", "senderName": "Serkan", "text": "Kimsiniz? Bu hattı nereden buldunuz?", "time": "19:30"},
            {"sender": "Bilinmeyen Numara", "senderName": "Bilinmeyen", "text": "Mesajlarınız duruyor. İsterseniz Ziya Bey'e de gideriz.", "time": "19:31"},
            {"sender": "Serkan Yavuz", "senderName": "Serkan", "text": "Durun. Durun bir saniye. Bu... bu doğru değil. Fatma müvekkil yakını, dosya konuşuyoruz.", "time": "19:31"},
            {"sender": "Bilinmeyen Numara", "senderName": "Bilinmeyen", "text": "Dosya mı. Sesiniz titriyor avukat bey.", "time": "19:32"},
            {"sender": "Serkan Yavuz", "senderName": "Serkan", "text": "Ne istiyorsunuz tam olarak? Para mı? Ben... ben şimdi dışarıdayım, bu saatte konuşamam.", "time": "19:32"},
            {"sender": "Bilinmeyen Numara", "senderName": "Bilinmeyen", "text": "Bu gece düşünün. Yarın aynı numaradan ararız.", "time": "19:33"},
            {"sender": "Serkan Yavuz", "senderName": "Serkan", "text": "Lütfen... lütfen Ziya'ya gitmeyin. Ben hallederim, bir yolunu bulurum.", "time": "19:33"},
        ],
    },
    {
        "id": "phone-006-aras",
        "title": "GSM · 08 Kasım 2025, 20:00",
        "date": "08 Kasım 2025, 20:00",
        "duration": "1 dakika 55 saniye",
        "participants": ["Bilinmeyen Numara", "Dr. Aras Bulut"],
        "report": "",
        "messages": [
            {"sender": "Bilinmeyen Numara", "senderName": "Bilinmeyen", "text": "Dr. Aras. Sahte eser satışında siz de varsınız. Üniversiteye söyleriz, kariyeriniz biter.", "time": "20:00"},
            {"sender": "Dr. Aras Bulut", "senderName": "Aras", "text": "Kim arıyor? Bu ne saçmalık.", "time": "20:00"},
            {"sender": "Bilinmeyen Numara", "senderName": "Bilinmeyen", "text": "Eski dosyanız duruyor. Ziya da biliyor. İsterseniz gazeteye gideriz.", "time": "20:01"},
            {"sender": "Dr. Aras Bulut", "senderName": "Aras", "text": "O dosya kapandı. Bir daha o kelimeleri kullanırsanız avukatım sizi arar. Beni tehdit etmeyin.", "time": "20:01"},
            {"sender": "Bilinmeyen Numara", "senderName": "Bilinmeyen", "text": "Soğukkanlısınız. Bakalım yarın da öyle olacak mısınız.", "time": "20:02"},
            {"sender": "Dr. Aras Bulut", "senderName": "Aras", "text": "Yarın laboratuvardayım. Sizinle işim yok. Bu hattı kapatıyorum.", "time": "20:02"},
        ],
    },
]

VAKA1_STATEMENT_PATCHES = {
    "sema-karam": {
        "content": "Sabah Mehmet'in çığlığıyla uyandım. Aşağı indiğimde Ziya merdivenlerin dibindeydi. O sahneyi hâlâ taşıyorum.\n\nDün akşam yemekte herkesin önünde Elif'i övdü, koleksiyonun geleceğini ona bırakacağını söyledi. Masada duramadım; kalktım, odama çıktım. Koridorda son kez onu su bardağıyla kütüphaneye giderken gördüm. Masa düzgündü. Kapımı kapattım, sakinleştirici aldım. Sabaha kadar odadan çıkmadım.",
        "questions": [
            {"question": "O gece odanızdan çıktınız mı?", "answer": "Hayır. Yemeği yarıda bırakıp çıktım, sakinleştirici alıp yattım. Sabah kahyanın sesine kadar oradaydım."},
            {"question": "İlaç dolabınızı son ne zaman kontrol ettiniz?", "answer": "Birkaç gün önce kapağın aralık kaldığını fark ettim, önemsemedim. Ayşe odamı temizler, belki o bırakmıştır. O gece yalnızca sakinleştirici aldım."},
            {"question": "Burak Demir ile aranız nasıldı?", "answer": "Yeğen. Yalıya gelince birkaç kelime ederiz. Amcasıyla didişir, bana da dert yanardı. O kadar."},
            {"question": "Mehmet Çelik'i neden aradınız?", "answer": "Yemekten sonra Ziya için içim rahat etmedi. Mehmet'e 'odasında mı' diye sordum. Hat kötüydü, net anlaşamadık."},
            {"question": "19:00 civarı bilinmeyen bir numara sizi aradı. Ne konuştunuz?", "answer": "Saçma bir tehditti. Burak'la ilişkim varmış gibi konuştular. Umursamadım, yalan. Numarayı kaydedip kapattım."},
        ],
    },
    "burak-demir": {
        "content": "Amcam son dönemde her karşılaşmamızda borçlarımı yüzüme vuruyordu. Yemekten sonra kütüphanede yardım istedim; tek kuruş vermeyeceğini, vasiyeti değiştirip her şeyi vakfa bırakacağını söyledi. Bağırdım, kapıyı çarptım, odama çıkıp içtim.\n\nGece tuvalete çıkınca koridorda Dr. Aras'la karşılaştım. Sonra odama döndüm. Amcamı öldürmedim. Ondan para isterdim, kızardım. Bu boyuta taşıyan ben değilim.",
        "questions": [
            {"question": "Koridorda gördüğünüz karartıyı tarif eder misiniz?", "answer": "Işıklar gidip geliyordu. Merdiven başında bir silüet vardı, erkek gibi duruyordu, hemen kayboldu. İşimi halledip odama döndüm. Sabah olay yerine en son gelenlerden biri bendim."},
            {"question": "Arabanızın torpidosunda bir tehdit notu bulundu. Bunun hakkında ne diyeceksiniz?", "answer": "Evet... dün sabah aslında camda gördüm. 'Amcan ödemezse sen ödersin. Yarına kadar 500 bin' yazıyordu. Korktum, torpidoya sıkıştırdım. Amcama söylemedim; zaten kızacaktı. Yazının tefecilerden geldiğine eminim."},
            {"question": "Sema Hanım'ın kapısında parmak iziniz çıktı. O gece odasına girdiniz mi?", "answer": "Girmedim. Amcam orada mı diye kapıya dokundum. İçeride olmayınca kütüphaneye indim."},
            {"question": "Bilinmeyen numaradan gelen mesajları gördünüz mü?", "answer": "Gördüm. 'Yarın son gün' diye yazıyorlardı. Süre istedim. Ne yapacağımı bilmiyordum."},
        ],
    },
    "fatma-demir": {
        "content": "Ziya Bey kibar görünürdü ama sertti. Burak'ın borçları için yardım istedim, geri çevirdi. 'Eşin mirası hak etmiyor' dedi. Serkan Bey de oradaydı, uyardı.\n\nFırtına gecesi kendi evimdeydim. Ayşe çaya çağırdı, biraz oturduk. Rüzgar artınca döndüm. Sabah haberi alınca yıkıldım.",
        "questions": [
            {"question": "Serkan Yavuz ile neden tekrar görüştünüz?", "answer": "Vasiyet değişirse Burak'ın payı eriyordu. Serkan Bey payların oynayacağını söyleyince endişelendim. Başka bir niyetim yoktu."},
            {"question": "O gece Serkan'ı aramanızın sebebi neydi?", "answer": "Ayşe gittikten sonra içim sıkıştı. Akıl almak istedim. Hat koptu, uzatamadık."},
            {"question": "Ayşe ile ne konuştunuz? Saat konusunda ifadeler çelişiyor.", "answer": "Çay içtik. O işten, ben borçtan bahsettim. Sema Hanım'la ilgili bir kuşkumu açtım, 'karışma' dedi. Saat 19:30 gibi geldiğini sanıyorum ama tam dakikayı tutturamam."},
        ],
    },
    "elif-soykan": {
        "content": "Ziya Bey mentörümdü, aynı zamanda en çok zorlayan insandı. Yalıda bana küçük bir çalışma odası verdi. Dün akşam yemekte Sema Hanım'ın önünde beni 'veliaht' ilan etti; yerin dibine girdim. Üstüne benim bulduğum iki parçayı kendi adıyla tanıtmak istedi.\n\nGece çalışma odasına çekildim. Jeneratör aralıklarla çalışıyordu. Sabaha kadar oradaydım.",
        "questions": [
            {"question": "Kütüphanedeki tartışmada ne oldu?", "answer": "'Lütfen yapmayın, bu benim adım' dedim. 'Sanat dünyası acımasızdır' diye bağırdı. Ellerim titredi, odadan çıktım. Ondan sonra kapımı kilitledim."},
            {"question": "Maktulün elindeki porselen parçası nedir?", "answer": "Üçüncü kat sahanlığındaki vazo. Ziya 'Ming' derdi. Analizini yaptım, sahte çıktı. Dr. Aras da baktı. Ziya kabul etmedi, saklamamızı istedi."},
            {"question": "Sahte evrak düzenlediğiniz iddiası doğru mu?", "answer": "Hayır. Tefecilerle işim yok. Belgelerim yasal. Bu düpedüz iftira; 18:00'de de bilinmeyen bir numara aynı yalanı telefonla söyledi, kapattım."},
            {"question": "Ayşe Yılmaz'ı neden aradınız?", "answer": "Atölyede su sızıntısı olur mu diye. Hat kötüydü, malzeme sordum, netleşmedi."},
            {"question": "Can Özkan aradığında ne dediniz?", "answer": "Sahte eser sordu. Ming vazosu için 'evet, sahte, Ziya kabul etmedi' dedim. Hat kesilince kapattık. Başka bir şey uydurmadım."},
        ],
    },
    "aras-bulut": {
        "content": "Ziya zordu. Saat 21:00 civarı kütüphaneye indim, Ming vazosunun sahte olduğunu söyledim. Dinlemedi. Eski defterleri açıp 'konuşursan yakarım' dedi. Atölyeme döndüm.\n\nGece havanımı unuttuğumu fark edip geri gittim. Koridorda Burak'ı Sema'nın kapısında gördüm. Kütüphane kilitliydi, içeriden boğuk bir ses geldi. Odama döndüm.",
        "questions": [
            {"question": "Ziya sizi geçmişinizle tehdit edince ne yaptınız?", "answer": "Karşılık vermedim. 'Bu gece bitirelim' dedim, atölyeye çıktım. Tartışmayı uzatmak istemedim."},
            {"question": "Havan ve tokmak neden kütüphanedeydi?", "answer": "Pigment göstermek için götürmüştüm. Kavgadan sonra unuttum. Geri almaya gittiğimde kapı kilitliydi."},
            {"question": "İçeriden gelen ses nasıldı?", "answer": "Boğuktu. 'Rahatsız etmeyin' gibi geldi, ya bağırdı ya inledi. Kapıyı zorlamadım."},
            {"question": "20:00'de sizi arayan numarayı tanıyor musunuz?", "answer": "Tanımıyorum. Eski bir skandalı yüzüme vurup üniversiteyle tehdit ettiler. Soğukkanlı cevap verip kapattım. O konu kapanmıştı."},
        ],
    },
    "mehmet-kahya": {
        "content": "Fırtına bastırmadan her şeyi kilitleyip lojmana geçtim. Ziya 'sen de dinlen' demişti. Gece jeneratör kesildi sandım, pencereler buğuluydu, yalıya girmedim.\n\nÇıkarken kütüphanede viski bardağı ve yanında fazla parlak, yeni silinmiş gibi bir su bardağı gördüm. Sabah döndüğümde o sahneyle karşılaştım.",
        "questions": [
            {"question": "Ziya Bey'i son gördüğünüzde ne dedi?", "answer": "'İyi geceler Mehmet' dedi. Lamba yanıyordu. Başka bir şey konuşmadık."},
            {"question": "Ayşe ile aranız nasıldı?", "answer": "İş arkadaşlığı. Birlikte çalışırız, hepsi bu."},
            {"question": "Sema Hanım sizi arayınca ne söylediniz?", "answer": "Ziya'yı merak etmişti. Hat kesiliyordu. Odada olduğunu söyleyebildim, uzatamadık."},
        ],
    },
    "ayse-temizlikci": {
        "content": "Fırtına gecesi lojmanda Fatma ile çay içtik. Borçtan, işten konuştuk. Saat 19:30 mu 19:45 mi, karıştı. Sabah o manzarayı görünce dizlerimin bağı çözüldü. Ekmek teknem burası.",
        "questions": [
            {"question": "Sema Hanım'ın ilaç dolabında ne gördünüz?", "answer": "Birkaç gün önce kapak aralıktı. Mavi etiketli Digoksin şişesini fark ettim. Elif Hanım'ı dolabın önünde bir şeye bakarken gördüm, beni fark etmedi. Kapatıp gittim."},
            {"question": "Üniformanızın cebindeki reçete kimin?", "answer": "Yerde buldum, çöpe mi atıldı diye bakacaktım. Sahibine sorayım derken cebimde unuttum. Sema Hanım'ın."},
            {"question": "Anahtarlarınız neredeydi?", "answer": "Dolapta unuttum. Acele çıktım. Mehmet Bey'de yedek var."},
            {"question": "Elif sizi arayınca ne istedi?", "answer": "Temizlik malzemesi sordu sanırım. Hat kötüydü."},
            {"question": "Tefecilerle işiniz var mı?", "answer": "Yok. Öyle işlere girmem. Korkarım, evet. Ama aracı değilim."},
        ],
    },
    "can-ozkan": {
        "content": "Ziya'yı gençliğimden beri tanırım. Koleksiyonu müzeye bağışlayacağını söylerdi. Elif'i veliaht ilan etmesi her şeyi değiştirdi. Dr. Aras arayıp sahte eser deyince Ziya'yı aradım, ulaşamadım. Elif'le kısa konuştum; sesi gergindi. Sabah ölüm haberini alınca hem dostumu hem müzenin geleceğini kaybetmiş gibi oldum.",
        "questions": [
            {"question": "O gece evde miydiniz?", "answer": "Evet. Fırtına şiddetliydi, çıkmadım. 23:15'te Aras'la tekrar konuştuk."},
            {"question": "Sahte eser iddiasını ilk kimden duydunuz?", "answer": "Aras'tan. Öncesinde bilmiyordum. Ming ve yeni Osmanlı parçasının sahte olduğunu söyledi."},
            {"question": "Elif ile bağış anlaşması yüzünden aranız bozuldu mu?", "answer": "Profesyonel rekabet vardı. Elif yetenekli ama deneyimsiz. Koleksiyonun ona kalması müzeyi zora sokardı. Kişisel bir husumet değil."},
        ],
    },
    "serkan-yavuz": {
        "content": "Ziya'nın avukatı ve sırdaşıydım. Vasiyette Burak'ın payını azaltıp vakfa ağırlık vermek istiyordu. Fırtına gecesi imza için çağırdı. Kısa görüştük, yorgundu. Misafir odasında kaldım. Gece telefonlarım susmadı. Sabah kahyanın çığlığına uyandım.",
        "questions": [
            {"question": "Can Özkan hatların çekmediğini söylüyor. Siz nasıl görüştünüz?", "answer": "21:00 sularında Sema Hanım aradı, sözleşmeyi konuştuk. Benim hattım tuttu. Belki onun baz istasyonu farklıdır."},
            {"question": "Fatma Demir ile ilişkiniz ne kadardı?", "answer": "Eşinin mirası için birkaç kez geldi. İş konuştuk. Başka bir şey iddia edenler şantaj yapıyor."},
            {"question": "19:30'daki bilinmeyen arama neydi?", "answer": "Fatma'yı yüzüme vurdular, baroyla tehdit ettiler. Sesim titredi, inkar etmiyorum. 'Yarın ararız' deyip kapattılar. O gece odadan çıkmadım."},
            {"question": "GPS'iniz 21:00'den sonra kaybolmuş.", "answer": "Elektrik kesildi, hatlar düştü. Misafir odasındaydım. Baz istasyonu etkilenmiş olabilir."},
            {"question": "Odadan çıktınız mı?", "answer": "Bir kez, tuvalet için. Koridor karanlıktı. Kütüphane kapalıydı, ses yoktu. Döndüm."},
        ],
    },
}

WHATSAPP_EXPAND = {
    "whatsapp-003": [
        {"sender": "Elif Soykan", "senderName": "Elif", "text": "Dr. Aras, Ziya Bey ile sahte eserler hakkında konuştunuz mu?", "time": "20:15"},
        {"sender": "Dr. Aras Bulut", "senderName": "Aras", "text": "Az önce indim. Dinlemedi. Yarın laboratuvar notunu bırakırım.", "time": "20:16"},
        {"sender": "Elif Soykan", "senderName": "Elif", "text": "Yemekte herkesin içinde veliaht dedi. Sema Hanım kalktı gitti. Bu iş büyüyor.", "time": "20:16"},
        {"sender": "Dr. Aras Bulut", "senderName": "Aras", "text": "Büyütmeyelim. Vazo sahte, o kadar. Ziya kabul etmezse tutanak tutarız.", "time": "20:17"},
        {"sender": "Elif Soykan", "senderName": "Elif", "text": "Tamam. Ben odadayım. Bir şey olursa yazın.", "time": "20:17"},
    ]
}


def safe_title(item: dict, kind: str) -> str:
    date = str(item.get("date") or "").strip()
    duration = str(item.get("duration") or "").strip()
    if kind == "whatsapp":
        return f"WhatsApp · {date}" if date else "WhatsApp görüşmesi"
    if date and duration:
        return f"GSM · {date} · {duration}"
    if date:
        return f"GSM · {date}"
    return "GSM kaydı"


def neutralize_list(items: list | None, kind: str) -> None:
    if not isinstance(items, list):
        return
    for item in items:
        if not isinstance(item, dict):
            continue
        title = str(item.get("title") or "")
        if "\n" in title or "BAŞLIK" in title or "KONU:" in title or "Gizli Arama" in title:
            item["title"] = safe_title(item, kind)
        elif kind == "whatsapp" and " - " in title and "WhatsApp" not in title:
            item["title"] = safe_title(item, kind)
        elif kind == "gsm" and title.startswith("GSM KAYIT RAPORU"):
            item["title"] = safe_title(item, kind)


def patch_vaka1(data: dict) -> None:
    sections = data.setdefault("sections", {})
    conversations = sections.setdefault("conversations", {})
    phones = conversations.get("phoneCalls") or []
    new_phones = []
    inserted = False
    for call in phones:
        if call.get("id") == "phone-006":
            if not inserted:
                new_phones.extend(TEFECİ_CALLS)
                inserted = True
            continue
        if call.get("id") == "phone-002":
            call["title"] = "GSM · 08 Kasım 2025, 21:05"
            call["messages"] = [
                {"sender": "Sema Karam", "senderName": "Sema", "text": "Serkan Bey, bu evlilik bitiyor. Ziya beni duymuyor. Boşanmak istiyorum.", "time": "21:05"},
                {"sender": "Serkan Yavuz", "senderName": "Serkan", "text": "Sema Hanım, sakin. Sözleşme var, acele etmeyin.", "time": "21:06"},
                {"sender": "Sema Karam", "senderName": "Sema", "text": "Yalı, koleksiyon... payım ne olacak? Elif'e her şeyi bırakırsa ben nerede kalacağım?", "time": "21:08"},
                {"sender": "Serkan Yavuz", "senderName": "Serkan", "text": "Yarın evrakları açarız. Bu gece imza var, Ziya yorgun. Şimdi yüzleşmeyin.", "time": "21:10"},
                {"sender": "Sema Karam", "senderName": "Sema", "text": "Yüzleşmeyeceğim. Odadayım. Sadece bilin istedim.", "time": "21:12"},
            ]
        if call.get("id") == "phone-005":
            call["title"] = "GSM · 08 Kasım 2025, 20:30"
            call["messages"] = [
                {"sender": "Mehmet Çelik", "senderName": "Mehmet", "text": "Fatma, fırtına çok kötü. Lojmanda kalacağım, eve dönemem.", "time": "20:30"},
                {"sender": "Eşi Fatma Çelik", "senderName": "Fatma", "text": "Yalıda herkes duruyor mu? Ziya Bey yine bağırdı mı?", "time": "20:31"},
                {"sender": "Mehmet Çelik", "senderName": "Mehmet", "text": "Yemek yarıda kaldı. Elif ve doktorla eser konuşuldu, tansiyon yükseldi. Ben çıktım.", "time": "20:32"},
                {"sender": "Eşi Fatma Çelik", "senderName": "Fatma", "text": "Sen karışma. Kapıları kilitle, sabah konuşuruz.", "time": "20:33"},
            ]
        if call.get("id") == "phone-012":
            call["title"] = "GSM · 08 Kasım 2025, 22:30"
            call["report"] = "Hat parazitli. Döküm kısmi."
            call["messages"] = [
                {"sender": "Elif Soykan", "senderName": "Elif", "text": "Ayşe... atölye... su var mı?", "time": "22:30"},
                {"sender": "Ayşe Yılmaz", "senderName": "Ayşe", "text": "...duyamıyorum... lojmandayım...", "time": "22:31"},
                {"sender": "Elif Soykan", "senderName": "Elif", "text": "Tamam... yarın.", "time": "22:31"},
            ]
        if call.get("id") == "phone-014":
            call["title"] = "GSM · 08 Kasım 2025, 23:15"
            call["report"] = "Hat parazitli. Döküm kısmi."
            call["messages"] = [
                {"sender": "Sema Karam", "senderName": "Sema", "text": "Mehmet Bey... Ziya odada mı?", "time": "23:15"},
                {"sender": "Mehmet Çelik", "senderName": "Mehmet", "text": "...kütüphane... duyamıyorum...", "time": "23:16"},
                {"sender": "Sema Karam", "senderName": "Sema", "text": "Tamam... tamam.", "time": "23:16"},
            ]
        new_phones.append(call)
    if not inserted:
        new_phones.extend(TEFECİ_CALLS)
    conversations["phoneCalls"] = new_phones

    whatsapp = conversations.get("whatsappConversations") or []
    for conv in whatsapp:
        if conv.get("id") in WHATSAPP_EXPAND:
            conv["messages"] = WHATSAPP_EXPAND[conv["id"]]
        neutralize_list([conv], "whatsapp")
    conversations["whatsappConversations"] = whatsapp
    neutralize_list(conversations["phoneCalls"], "gsm")

    for suspect in sections.get("suspects") or []:
        patch = VAKA1_STATEMENT_PATCHES.get(suspect.get("id"))
        if not patch:
            continue
        statement = suspect.setdefault("statement", {})
        statement["content"] = patch["content"]
        statement["questions"] = patch["questions"]


def expand_short_threads(items: list | None) -> None:
    if not isinstance(items, list):
        return
    for item in items:
        if not isinstance(item, dict):
            continue
        messages = item.get("messages")
        if not isinstance(messages, list) or len(messages) != 2:
            continue
        participants = item.get("participants") or []
        if len(participants) < 2:
            continue
        a, b = participants[0], participants[1]
        last_time = str(messages[-1].get("time") or "")
        extra = {
            "sender": a,
            "text": "Tamam, sonra yüz yüze konuşuruz. Bu hatta fazla yazmayalım.",
            "time": last_time,
        }
        # Keep existing two lines; add a closing beat so it is not a summary dump.
        if not any("yüz yüze" in str(m.get("text") or "") for m in messages):
            messages.append(extra)


def sync_source_case(data: dict) -> None:
    sections = data.get("sections") or {}
    source = sections.get("sourceCase")
    if not isinstance(source, dict):
        return
    conv = sections.get("conversations") or {}
    source["whatsappConversations"] = conv.get("whatsappConversations")
    source["phoneCalls"] = conv.get("phoneCalls")
    source["suspects"] = sections.get("suspects")


def main() -> None:
    for path in sorted(CASES_DIR.glob("vaka-*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        sections = data.setdefault("sections", {})
        conv = sections.setdefault("conversations", {})
        if path.name == "vaka-1.json":
            patch_vaka1(data)
        else:
            neutralize_list(conv.get("whatsappConversations"), "whatsapp")
            neutralize_list(conv.get("phoneCalls"), "gsm")
            expand_short_threads(conv.get("whatsappConversations"))
            expand_short_threads(conv.get("phoneCalls"))
        sync_source_case(data)
        path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(f"updated {path.name}")


if __name__ == "__main__":
    main()
