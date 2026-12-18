// ============================================================================
//  СИМУЛЯТОР АТАК НА СЕРВЕРЫ (учебная программа)
//  Только стандартная библиотека C++. Никаких сокетов и сетевых вызовов:
//  все серверы, боты и атаки - виртуальные, реальный трафик НЕ отправляется.
//
//  Сборка:   g++ -std=c++17 -O2 ddos_sim.cpp -o ddos_sim
//  Windows:  перед запуском выполните  chcp 65001  (для русского текста)
// ============================================================================
#include <iostream>
#include <iomanip>
#include <string>
#include <vector>
#include <deque>
#include <random>
#include <algorithm>
#include <sstream>
#include <thread>
#include <chrono>
#include <cmath>
#include <cstdlib>

using namespace std;

// ---------- настройки вывода ----------
const bool COLOR = true;        // false, если терминал не понимает ANSI-цвета
const int  TICK_DELAY_MS = 120; // задержка между секундами симуляции (0 - без задержки)

const char* RST = "\033[0m";
const char* RED = "\033[31m";
const char* GRN = "\033[32m";
const char* YEL = "\033[33m";
const char* CYN = "\033[36m";
const char* MAG = "\033[35m";

string col(const string& s, const char* c) { return COLOR ? string(c) + s + RST : s; }

// ---------- генератор случайных чисел ----------
mt19937 rng(random_device{}());
double rnd(double a, double b) { return uniform_real_distribution<double>(a, b)(rng); }

// ---------- типы атак ----------
enum Atk { ICMP = 0, UDP, SYN, HTTPGET, HTTPPOST, TLSX, SLOW,
           BRUTE, CRED, RCE, RANSOM, MITM, ATK_N };

struct AtkInfo {
    const char* name;
    const char* group;
    const char* defName;   // какая защита работает против атаки
    const char* desc;
    double power;          // "сила" одного бота (условных запросов/с)
    double kNet, kCpu, kRam, kConn, kDb;  // как атака нагружает ресурсы
    int kind;              // 0 - DoS/DDoS, 1 - проникновение/перехват
};

const AtkInfo ATK[ATK_N] = {
 {"ICMP-флуд", "DoS/DDoS", "Firewall + ICMP rate-limit",
  "Лавина ICMP-пакетов забивает входящий канал.", 0.9, 1.0, 0.10, 0.05, 0.10, 0.0, 0},
 {"UDP-флуд", "DoS/DDoS", "Anti-DDoS фильтрация (scrubbing)",
  "Поток UDP-датаграмм переполняет канал и порты.", 1.2, 1.0, 0.20, 0.05, 0.10, 0.0, 0},
 {"SYN-флуд", "DoS/DDoS", "SYN cookies",
  "Полуоткрытые TCP-соединения занимают таблицу соединений.", 0.7, 0.3, 0.40, 0.30, 1.0, 0.0, 0},
 {"HTTP GET-флуд", "DoS/DDoS", "WAF + CDN-кэш",
  "Массовые GET-запросы к страницам нагружают веб-сервер и БД.", 1.0, 0.4, 0.60, 0.40, 0.5, 0.3, 0},
 {"HTTP POST-флуд", "DoS/DDoS", "WAF + лимит запросов",
  "Тяжёлые POST-запросы (поиск, формы) бьют по базе данных.", 0.8, 0.3, 0.50, 0.40, 0.4, 1.0, 0},
 {"SSL/TLS Exhaustion", "DoS/DDoS", "TLS-терминация, лимит renegotiation",
  "Постоянные TLS-рукопожатия съедают CPU сервера.", 0.5, 0.1, 1.00, 0.30, 0.4, 0.0, 0},
 {"Low and Slow (Slowloris)", "DoS/DDoS", "Таймауты + reverse proxy",
  "Медленные соединения держат все слоты воркеров занятыми.", 0.35, 0.05, 0.10, 0.30, 1.0, 0.0, 0},
 {"Брутфорс (SSH/RDP/панели)", "Брутфорс", "Fail2ban + ключи SSH/2FA",
  "Автоматический подбор паролей к службам управления.", 0.5, 0.05, 0.20, 0.05, 0.2, 0.2, 1},
 {"Credential stuffing", "Брутфорс", "MFA + защита от ботов",
  "Вход по утёкшим парам логин/пароль, нагрузка на БД аккаунтов.", 0.6, 0.1, 0.20, 0.10, 0.3, 0.6, 1},
 {"Эксплуатация уязвимостей (RCE)", "Эксплойт", "Патчи + IPS/WAF",
  "Атака на непропатченные службы: удалённое выполнение кода, root.", 0.3, 0.05, 0.15, 0.10, 0.1, 0.05, 1},
 {"Ransomware (шифровальщик)", "Вредоносное ПО", "Бэкапы + EDR",
  "Шифрование файлов и бэкапов, требование выкупа.", 0.3, 0.05, 0.40, 0.20, 0.1, 0.30, 1},
 {"MitM / sniffing", "Перехват сессий", "TLS 1.3 + HSTS",
  "Перехват токенов и сессий при слабой настройке TLS.", 0.4, 0.05, 0.05, 0.05, 0.1, 0.0, 1},
};

// ---------- сервер ----------
struct Server {
    string name, role, ip;
    double capacity;     // сколько условных запросов/с выдерживает без защиты
    int    dbMax;        // макс. подключений к БД
    double dbQpsMax;     // макс. запросов/с к БД
    double dbExposure;   // насколько сервер завязан на БД (0..1.2)
    double baseCpu, baseRam, baseNet, baseConn, baseDb;  // фоновая нагрузка
    int def[ATK_N];      // уровень защиты 0..99 по каждому типу атаки

    // состояние после атак
    bool   compromised = false;
    string compType;
    bool   infected = false;
    double encrypted = 0;     // % зашифрованных данных
    bool   mitmActive = false;
    long   stolen = 0;        // перехваченных сессий
    int    accounts = 0;      // скомпрометированных аккаунтов
    deque<string> log;        // лог событий последней атаки на этот сервер

    double avgDef() const {
        double s = 0; for (int i = 0; i < ATK_N; i++) s += def[i];
        return s / ATK_N;
    }
    void repair() {
        compromised = false; compType.clear(); infected = false;
        encrypted = 0; mitmActive = false; stolen = 0; accounts = 0; log.clear();
    }
    void pushLog(const string& s) {
        log.push_back(s);
        while (log.size() > 6) log.pop_front();
    }
    bool clean() const {
        return !compromised && !infected && encrypted == 0 && !mitmActive && stolen == 0 && accounts == 0;
    }
};

Server mk(const string& n, const string& role, const string& ip, double cap,
          int dbMax, double qps, double dbExp,
          double bc, double br, double bn, double bco, double bd,
          initializer_list<int> d) {
    Server s;
    s.name = n; s.role = role; s.ip = ip; s.capacity = cap;
    s.dbMax = dbMax; s.dbQpsMax = qps; s.dbExposure = dbExp;
    s.baseCpu = bc; s.baseRam = br; s.baseNet = bn; s.baseConn = bco; s.baseDb = bd;
    int i = 0; for (int v : d) if (i < ATK_N) s.def[i++] = v;
    return s;
}

vector<Server> makeServers() {
    vector<Server> v;
    //                 имя         роль                     IP(вымышл.)    cap    dbMax qps    dbExp  cpu ram net conn db
    //  защита:  ICMP UDP SYN GET POST TLS SLOW BRUTE CRED RCE RANSOM MITM
    v.push_back(mk("WEB-01",   "Веб-сервер (nginx)",     "10.0.1.10",  20000, 150, 8000, 0.8, 22, 35, 15, 20, 25,
        {70, 60, 65, 75, 55, 50, 60, 40, 35, 55, 50, 70}));
    v.push_back(mk("DB-01",    "СУБД (PostgreSQL)",      "10.0.2.20",  15000, 200, 12000, 1.2, 18, 45, 5, 10, 30,
        {80, 75, 70, 10, 10, 40, 50, 70, 60, 70, 85, 80}));
    v.push_back(mk("API-01",   "API-шлюз",               "10.0.1.30",  25000, 120, 9000, 1.0, 25, 40, 20, 25, 28,
        {60, 55, 60, 70, 60, 65, 55, 60, 55, 60, 55, 75}));
    v.push_back(mk("MAIL-01",  "Почтовый сервер",        "10.0.3.40",  12000, 60, 3000, 0.5, 15, 30, 10, 15, 12,
        {50, 50, 55, 30, 30, 60, 45, 50, 40, 50, 60, 60}));
    v.push_back(mk("SSH-GW",   "Бастион SSH",            "10.0.4.50",  8000, 20, 500, 0.2, 8, 15, 4, 8, 3,
        {60, 55, 70, 5, 5, 30, 65, 90, 70, 65, 60, 90}));
    v.push_back(mk("LEGACY-1", "Старый CRM (без патчей)","10.0.5.60",  3000, 40, 1200, 1.0, 30, 55, 12, 25, 35,
        {10, 10, 15, 10, 10, 10, 10, 10, 10, 5, 10, 10}));
    v.push_back(mk("EDGE-CDN", "CDN/Anti-DDoS узел",     "10.0.0.5",  400000, 300, 20000, 0.4, 12, 20, 18, 10, 5,
        {95, 95, 90, 95, 85, 90, 90, 50, 60, 70, 60, 85}));
    return v;
}

// ---------- вывод ----------
string bar(double v, int w = 10) {
    double c = max(0.0, min(v, 100.0));
    int f = (int)(c / 100.0 * w + 0.5);
    string s = "[";
    for (int i = 0; i < w; i++) s += (i < f ? '#' : '.');
    s += "]";
    ostringstream o;
    o << s << setw(4) << (int)min(v, 999.0) << "%";
    return o.str();
}

string defBar(int v) {
    string s = "[";
    int f = v / 5;
    for (int i = 0; i < 20; i++) s += (i < f ? '#' : '.');
    s += "]";
    ostringstream o; o << s << " " << setw(2) << v;
    const char* c = v >= 70 ? GRN : (v >= 40 ? YEL : RED);
    return col(o.str(), c);
}

string statusText(double avail) {
    if (avail >= 90) return col("РАБОТАЕТ", GRN);
    if (avail >= 60) return col("ЗАМЕДЛЕН", YEL);
    if (avail >= 15) return col("ПЕРЕГРУЖЕН", RED);
    return col("НЕДОСТУПЕН", RED);
}

void line(char c = '=', int n = 78) { cout << string(n, c) << "\n"; }

// ---------- рамки (учитывают UTF-8, а не байты) ----------
size_t u8len(const string& s) {
    size_t n = 0;
    for (unsigned char c : s) if ((c & 0xC0) != 0x80) n++;
    return n;
}
string rep(const string& u, int n) { string r; for (int i = 0; i < n; i++) r += u; return r; }

void clrScreen() { cout << "\033[2J\033[H"; }

void boxTop(const string& title, int w = 76, const char* c = nullptr) {
    int dash = w - 5 - (int)u8len(title);
    if (dash < 1) dash = 1;
    string s = "┌─ " + title + " " + rep("─", dash) + "┐";
    cout << (c ? col(s, c) : s) << "\n";
}
void boxMid(int w = 76, const char* c = nullptr) {
    string s = "├" + rep("─", w - 2) + "┤";
    cout << (c ? col(s, c) : s) << "\n";
}
void boxBot(int w = 76, const char* c = nullptr) {
    string s = "└" + rep("─", w - 2) + "┘";
    cout << (c ? col(s, c) : s) << "\n";
}
void boxLine(const string& text = "") { cout << "│ " << text << "\n"; }

// ---------- ввод ----------
string readLine(const string& prompt) {
    cout << prompt;
    string s;
    if (!getline(cin, s)) { cout << "\n"; exit(0); }
    return s;
}

long readNum(const string& prompt, long lo, long hi) {
    while (true) {
        string s = readLine(prompt);
        try {
            long v = stol(s);
            if (v >= lo && v <= hi) return v;
        } catch (...) {}
        cout << "  Введите число от " << lo << " до " << hi << ".\n";
    }
}

vector<int> readTargets(size_t n) {
    while (true) {
        string s = readLine("Цели (номера серверов через пробел, 0 = все): ");
        istringstream is(s);
        vector<int> r; int x; bool ok = true;
        while (is >> x) {
            if (x == 0) { r.clear(); for (size_t i = 0; i < n; i++) r.push_back((int)i); return r; }
            if (x < 1 || x > (int)n) { ok = false; break; }
            if (find(r.begin(), r.end(), x - 1) == r.end()) r.push_back(x - 1);
        }
        if (ok && !r.empty()) return r;
        cout << "  Неверный ввод.\n";
    }
}

Atk chooseAttack() {
    cout << "\nТипы атак:\n";
    for (int i = 0; i < ATK_N; i++)
        cout << "  " << right << setw(2) << i + 1 << ") " << ATK[i].name << "  [" << ATK[i].group << "]\n";
    return (Atk)(readNum("Выберите атаку: ", 1, ATK_N) - 1);
}

// ---------- статистика прогона ----------
struct Stat {
    double peakCpu = 0, peakDb = 0, minAvail = 100, sumAvail = 0, blockedSum = 0;
    double peakDbHarm = 0, sumDbHarm = 0;
    int down = 0, n = 0;
    bool wasClean = true;
};

string dbHarmLabel(double h) {
    if (h < 10) return col("минимальный", GRN);
    if (h < 35) return col("заметный", GRN);
    if (h < 60) return col("ощутимый (просадка запросов)", YEL);
    if (h < 85) return col("тяжёлый (риск потери запросов/данных)", RED);
    return col("критический (БД может лечь)", RED);
}

// ---------- симуляция проникновения / перехвата ----------
void intrusionTick(Server& s, Atk a, long per, int t, vector<string>& ev) {
    double def = s.def[a] / 100.0;
    double intensity = min(1.0, per / 5000.0);
    double k = (1.0 - def) * (1.0 - def);
    double mult = 0.3 + 0.7 * intensity;

    switch (a) {
    case BRUTE: case CRED: {
        if (!s.compromised && rnd(0, 1) < 0.30 * mult * k) {
            s.compromised = true;
            s.compType = (a == BRUTE) ? "подобран пароль администратора" : "вход по утёкшим данным";
            ev.push_back("ВЗЛОМ: " + s.compType);
        }
        if (a == CRED) {
            int n = (int)(per * 0.002 * (1.0 - def) * rnd(0.5, 1.5));
            if (n > 0) { s.accounts += n; ev.push_back("скомпрометировано аккаунтов: +" + to_string(n)); }
        }
        break;
    }
    case RCE: {
        if (!s.compromised && rnd(0, 1) < 0.20 * mult * k) {
            s.compromised = true;
            s.compType = "RCE, получены права root/Administrator";
            ev.push_back("ВЗЛОМ: " + s.compType);
        }
        break;
    }
    case RANSOM: {
        if (!s.infected && s.encrypted < 100 && rnd(0, 1) < 0.25 * mult * k) {
            s.infected = true;
            ev.push_back("шифровальщик запущен на сервере");
        }
        if (s.infected) {
            if (rnd(0, 1) < def * 0.35) {
                s.infected = false;
                ev.push_back("EDR остановил шифрование, данные восстановлены из бэкапа");
                s.encrypted *= (1.0 - def);
            } else {
                s.encrypted += 12.0 * (1.0 - def * 0.9) * rnd(0.7, 1.3);
                if (s.encrypted >= 100) {
                    s.encrypted = 100; s.infected = false;
                    ev.push_back("ВСЕ ДАННЫЕ ЗАШИФРОВАНЫ - требование выкупа");
                }
            }
        }
        break;
    }
    case MITM: {
        if (!s.mitmActive && rnd(0, 1) < 0.35 * mult * k) {
            s.mitmActive = true;
            ev.push_back("перехват трафика начался (слабый TLS)");
        }
        if (s.mitmActive) {
            long n = (long)(per / 200.0 * (1.0 - def) * rnd(0.5, 1.5)) + 1;
            s.stolen += n;
        }
        break;
    }
    default: break;
    }
    (void)t;
}

// ---------- основная кампания ----------
void runCampaign(vector<Server>& all, const vector<int>& targets, Atk a, long bots, int ticks) {
    const AtkInfo& A = ATK[a];
    vector<Stat> st(targets.size());
    long per = max(1L, bots / (long)targets.size());

    for (size_t i = 0; i < targets.size(); i++) {
        st[i].wasClean = all[targets[i]].clean();
        all[targets[i]].log.clear();
    }

    const int W = 76;

    for (int t = 0; t < ticks; t++) {
        clrScreen();

        // ---- заголовок-дашборд ----
        boxTop("АТАКА", W, RED);
        boxLine(col(string(A.name) + "  [" + A.group + "]", RED));
        boxLine("Ботнет: " + to_string(bots) + " узлов -> " + to_string(targets.size())
                + " цел(ь/и), по " + to_string(per) + " на каждую");
        {
            int filled = (int)((t + 1) * 40.0 / ticks + 0.5);
            string pb = "[" + rep("#", filled) + rep(".", 40 - filled) + "]";
            boxLine("Время: " + pb + "  секунда " + to_string(t + 1) + "/" + to_string(ticks));
        }
        boxLine(col("(симуляция, реальный трафик не отправляется)", CYN));
        boxBot(W, RED);
        cout << "\n";

        for (size_t i = 0; i < targets.size(); i++) {
            Server& s = all[targets[i]];
            double ramp = min(1.0, (t + 1) / 3.0);
            double raw = per * A.power / s.capacity * 100.0;
            double P = raw * (1.0 - s.def[a] / 100.0) * ramp * rnd(0.85, 1.15);

            double cpu  = s.baseCpu  + P * A.kCpu  + rnd(-2, 2);
            double ram  = s.baseRam  + P * A.kRam  + rnd(-1, 1);
            double net  = s.baseNet  + P * A.kNet  + rnd(-2, 2);
            double conn = s.baseConn + P * A.kConn + rnd(-2, 2);
            double dbHarmNow = max(0.0, P * A.kDb * s.dbExposure);   // вред БД именно от этой атаки
            double db   = s.baseDb + dbHarmNow + rnd(-2, 2);
            if (s.encrypted > 0) { cpu += s.encrypted * 0.3; db += s.encrypted * 0.2; }
            cpu = max(cpu, 0.0); ram = max(ram, 0.0); net = max(net, 0.0);
            conn = max(conn, 0.0); db = max(db, 0.0); dbHarmNow = min(100.0, dbHarmNow);

            double worst = max({cpu, ram, net, conn, db});
            double avail = max(0.0, min(100.0, 100.0 - (worst > 70 ? (worst - 70) * 1.5 : 0.0)));
            double lat = 20 + (worst > 70 ? (worst - 70) * 45 : 0) + rnd(0, 8);

            int dbConn = (int)min((double)s.dbMax, db / 100.0 * s.dbMax);
            double qps = min(db, 100.0) / 100.0 * s.dbQpsMax;
            int slow = db > 70 ? (int)((db - 70) * 1.8) : 0;
            double lag = db > 80 ? (db - 80) * 0.15 : 0.0;

            Stat& x = st[i];
            x.peakCpu = max(x.peakCpu, cpu);
            x.peakDb = max(x.peakDb, db);
            x.peakDbHarm = max(x.peakDbHarm, dbHarmNow);
            x.sumDbHarm += dbHarmNow;
            x.minAvail = min(x.minAvail, avail);
            x.sumAvail += avail;
            x.blockedSum += s.def[a] * rnd(0.97, 1.0);
            if (avail < 15) x.down++;
            x.n++;

            vector<string> ev;
            if (A.kind == 1) intrusionTick(s, a, per, t, ev);

            // запись в живой лог этого сервера (каждую секунду)
            ostringstream ls;
            ls << "[" << setw(2) << setfill('0') << (t + 1) << setfill(' ') << "с] CPU "
               << (int)cpu << "% RAM " << (int)ram << "% БД " << (int)db
               << "% ущерб БД " << (int)dbHarmNow << "% - ";
            {
                ostringstream tmp; tmp << statusText(avail);
                ls << (COLOR ? tmp.str() : (avail >= 90 ? "РАБОТАЕТ" : avail >= 60 ? "ЗАМЕДЛЕН" : avail >= 15 ? "ПЕРЕГРУЖЕН" : "НЕДОСТУПЕН"));
            }
            s.pushLog(ls.str());
            for (auto& e : ev) s.pushLog(col("!! [" + to_string(t + 1) + "с] " + e, MAG));

            // ---- панель сервера ----
            string title = s.name + "  защита " + to_string(s.def[a]) + "/99";
            boxTop(title, W);
            boxLine("IP " + s.ip + " | статус: " + statusText(avail) + " | отклик "
                    + (lat > 5000 ? string("таймаут") : to_string((int)lat) + " мс"));
            boxLine("CPU " + bar(cpu) + "  RAM " + bar(ram) + "  NET " + bar(net));
            boxLine("CONN" + bar(conn) + "  БД  " + bar(db)
                    + "   " + col("Ущерб БД (от атаки): " + to_string((int)dbHarmNow) + "%",
                                  dbHarmNow >= 60 ? RED : (dbHarmNow >= 25 ? YEL : GRN)));
            {
                ostringstream dl;
                dl << "подкл " << dbConn << "/" << s.dbMax << " | QPS " << (int)qps
                   << " | медл.зап " << slow << " | лаг репл " << fixed << setprecision(1) << lag << "с";
                boxLine(dl.str());
            }
            boxMid(W);
            boxLine(col("ЛОГ СЕРВЕРА (последние события):", CYN));
            for (auto& l : s.log) boxLine("  " + l);
            boxBot(W);
            cout << "\n";
        }
        if (TICK_DELAY_MS > 0) this_thread::sleep_for(chrono::milliseconds(TICK_DELAY_MS));
    }

    // ---- итоги ----
    boxTop("ИТОГИ АТАКИ: " + string(A.name), W, RED);
    boxBot(W, RED);
    for (size_t i = 0; i < targets.size(); i++) {
        Server& s = all[targets[i]];
        Stat& x = st[i];
        double avg = x.n ? x.sumAvail / x.n : 100;
        double blocked = x.n ? x.blockedSum / x.n : 0;
        double avgDbHarm = x.n ? x.sumDbHarm / x.n : 0;

        string res;
        if (A.kind == 0) {
            if (avg >= 90) res = col("УСТОЯЛ", GRN);
            else if (avg >= 50) res = col("ДЕГРАДАЦИЯ СЕРВИСА", YEL);
            else res = col("СЕРВИС ВЫВЕДЕН ИЗ СТРОЯ", RED);
        } else {
            if (s.encrypted >= 100) res = col("ЗАШИФРОВАН ПОЛНОСТЬЮ", RED);
            else if (s.encrypted > 0) res = col("ЧАСТИЧНО ЗАШИФРОВАН", YEL);
            else if (s.compromised) res = col("ВЗЛОМАН (" + s.compType + ")", RED);
            else if (s.stolen > 0) res = col("ПЕРЕХВАЧЕНО СЕССИЙ: " + to_string(s.stolen), RED);
            else res = col("АТАКА ОТБИТА", GRN);
        }

        boxTop(s.name, W);
        boxLine("защита от этой атаки: " + to_string(s.def[a]) + "/99, заблокировано ~"
                + to_string((int)blocked) + "% трафика");
        boxLine("доступность: мин " + to_string((int)x.minAvail) + "%, средняя " + to_string((int)avg) + "%"
                + " | пик CPU " + to_string((int)min(x.peakCpu, 999.0)) + "%"
                + " | простой " + to_string(x.down) + " с");
        boxLine("ущерб БД: пик " + to_string((int)min(x.peakDbHarm, 100.0))
                + "%, средний " + to_string((int)avgDbHarm) + "%");
        boxLine("уровень ущерба БД: " + dbHarmLabel(avgDbHarm));
        if (s.accounts > 0) boxLine("скомпрометировано аккаунтов: " + to_string(s.accounts));
        boxLine("результат: " + res);
        boxBot(W);
        cout << "\n";
    }
}

// ---------- меню ----------
void showServers(const vector<Server>& v) {
    cout << "\n";
    line('=');
    cout << " СЕРВЕРЫ (виртуальные)\n";
    line('-');
    for (size_t i = 0; i < v.size(); i++) {
        const Server& s = v[i];
        string state = s.clean() ? col("чист", GRN) : col("ЕСТЬ ПОСЛЕДСТВИЯ АТАК", RED);
        cout << " " << i + 1 << ") " << left << setw(9) << s.name << " " << s.ip
             << "  ср. защита " << (int)s.avgDef() << "/99  [" << state << "]\n";
        cout << "    " << s.role << "\n";
    }
    line('=');
}

void showDetails(const vector<Server>& v) {
    showServers(v);
    long id = readNum("Номер сервера для подробностей (0 - назад): ", 0, (long)v.size());
    if (id == 0) return;
    const Server& s = v[id - 1];
    cout << "\n";
    line('=');
    cout << " " << s.name << " - " << s.role << " (" << s.ip << ")\n";
    cout << " Пропускная способность без защиты: " << (long)s.capacity << " усл. запросов/с\n";
    cout << " База данных: до " << s.dbMax << " подключений, до " << (long)s.dbQpsMax
         << " QPS, зависимость сервиса от БД: " << (int)(s.dbExposure * 100) << "%\n";
    cout << " Фоновая нагрузка: CPU " << (int)s.baseCpu << "% | RAM " << (int)s.baseRam
         << "% | NET " << (int)s.baseNet << "% | БД " << (int)s.baseDb << "%\n";
    line('-');
    cout << " УРОВЕНЬ ЗАЩИТЫ (0..99):\n";
    for (int i = 0; i < ATK_N; i++)
        cout << "  " << left << setw(32) << ATK[i].name << " " << defBar(s.def[i])
             << "  " << ATK[i].defName << "\n";
    line('-');
    cout << " Состояние: ";
    if (s.clean()) cout << col("чист\n", GRN);
    else {
        cout << "\n";
        if (s.compromised) cout << "   - взломан: " << s.compType << "\n";
        if (s.encrypted > 0) cout << "   - зашифровано данных: " << (int)s.encrypted << "%\n";
        if (s.stolen > 0) cout << "   - перехвачено сессий: " << s.stolen << "\n";
        if (s.accounts > 0) cout << "   - скомпрометировано аккаунтов: " << s.accounts << "\n";
    }
    line('=');
}

void showTopology(vector<Server>& v) {
    auto find = [&](const string& nm) -> Server& {
        for (auto& s : v) if (s.name == nm) return s;
        return v[0];
    };
    auto node = [&](Server& s, const string& note = "") {
        string state = s.clean() ? col("чист", GRN) : col("СКОМПРОМЕТИРОВАН", RED);
        cout << "    " << col("[ " + s.name + " ]", CYN) << "  " << s.ip
             << "   защита " << defBar((int)s.avgDef()) << "   " << state;
        if (!note.empty()) cout << "   " << col(note, YEL);
        cout << "\n";
        if (!s.clean()) {
            if (s.compromised) cout << "        - " << col(s.compType, RED) << "\n";
            if (s.encrypted > 0) cout << "        - зашифровано данных: " << (int)s.encrypted << "%\n";
            if (s.stolen > 0) cout << "        - перехвачено сессий: " << s.stolen << "\n";
            if (s.accounts > 0) cout << "        - скомпрометировано аккаунтов: " << s.accounts << "\n";
        }
    };

    cout << "\n";
    line('=');
    cout << " ТОПОЛОГИЯ СЕТИ (цепочка серверов)\n";
    line('-');
    cout << "    " << col("[ ИНТЕРНЕТ / БОТНЕТ ]", MAG) << "\n";
    cout << "            │\n            ▼\n";
    node(find("EDGE-CDN"), "граница сети, anti-DDoS");
    cout << "            │\n     ┌──────┼───────────┐\n     ▼      ▼           ▼\n";
    node(find("WEB-01"));
    node(find("API-01"));
    node(find("MAIL-01"));
    cout << "     │      │\n     └──┬───┘\n        ▼\n";
    node(find("DB-01"), "центральная БД");
    cout << "\n";
    cout << "    Отдельный контур (управление / устаревшие системы):\n\n";
    node(find("SSH-GW"), "доступ администраторов");
    node(find("LEGACY-1"), "старая система, слабая защита!");
    line('=');
}

void showCatalog() {
    cout << "\n";
    line('=');
    cout << " КАТАЛОГ АТАК\n";
    line('-');
    for (int i = 0; i < ATK_N; i++) {
        cout << " " << setw(2) << i + 1 << ") " << col(ATK[i].name, CYN) << "  [" << ATK[i].group << "]\n";
        cout << "     " << ATK[i].desc << "\n";
        cout << "     Защита: " << ATK[i].defName << "\n";
    }
    line('=');
}

void attackMenu(vector<Server>& v) {
    showServers(v);
    Atk a = chooseAttack();
    vector<int> tg = readTargets(v.size());
    long bots = readNum("Размер ботнета (100 .. 5000000): ", 100, 5000000);
    int ticks = (int)readNum("Длительность атаки в секундах (5 .. 60): ", 5, 60);
    runCampaign(v, tg, a, bots, ticks);
}

void upgradeMenu(vector<Server>& v) {
    showServers(v);
    long id = readNum("Какой сервер усилить (0 - назад): ", 0, (long)v.size());
    if (id == 0) return;
    cout << "  0) Все типы защиты\n";
    for (int i = 0; i < ATK_N; i++) cout << "  " << setw(2) << i + 1 << ") " << ATK[i].defName << "\n";
    long k = readNum("Что усилить: ", 0, ATK_N);
    long add = readNum("На сколько пунктов усилить (1 .. 50): ", 1, 50);
    Server& s = v[id - 1];
    for (int i = 0; i < ATK_N; i++)
        if (k == 0 || i == k - 1) s.def[i] = (int)min(99L, s.def[i] + add);
    cout << "  Готово. Средняя защита " << s.name << ": " << (int)s.avgDef() << "/99\n";
}

void repairMenu(vector<Server>& v) {
    for (auto& s : v) s.repair();
    cout << "  Все серверы восстановлены (последствия атак сброшены).\n";
}

void resetDefenses(vector<Server>& v) {
    v = makeServers();
    cout << "  Серверы и уровни защиты возвращены к начальным.\n";
}

int main() {
    vector<Server> servers = makeServers();

    cout << "\n";
    line('*');
    cout << "   СИМУЛЯТОР АТАК НА СЕРВЕРЫ  (учебная модель, всё виртуально)\n";
    cout << "   Реальные пакеты не отправляются, сеть не используется.\n";
    line('*');

    while (true) {
        cout << "\n МЕНЮ\n"
             << "  1) Список серверов и их защита\n"
             << "  2) Подробно о сервере (защита по атакам, БД)\n"
             << "  3) Провести атаку (один или несколько серверов)\n"
             << "  4) Усилить защиту сервера\n"
             << "  5) Каталог атак\n"
             << "  6) Восстановить серверы после атак\n"
             << "  7) Сбросить всё к начальному состоянию\n"
             << "  8) Топология сети (цепочка серверов)\n"
             << "  0) Выход\n";
        long c = readNum("> ", 0, 8);
        switch (c) {
            case 1: showServers(servers); break;
            case 2: showDetails(servers); break;
            case 3: attackMenu(servers); break;
            case 4: upgradeMenu(servers); break;
            case 5: showCatalog(); break;
            case 6: repairMenu(servers); break;
            case 7: resetDefenses(servers); break;
            case 8: showTopology(servers); break;
            case 0: cout << "Выход.\n"; return 0;
        }
    }
}
