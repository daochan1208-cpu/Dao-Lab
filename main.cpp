// main.cpp  (PostgreSQL version - full)
// Requires: libpqxx, cpp-httplib, nlohmann/json
// Build example (PowerShell):
// g++ main.cpp -std=c++17 -O2 -pthread -I"C:\vcpkg\installed\x64-windows\include" -L"C:\vcpkg\installed\x64-windows\lib" -lpqxx -lpq -lws2_32 -o labequip_server.exe
#define _WIN32_WINNT 0x0A00
#include <algorithm>
#include <chrono>
#include <cctype>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <mutex>
#include <optional>
#include <random>
#include <sstream>
#include <string>
#include <unordered_map>
#include <vector>

#include "httplib.h"    // cpp-httplib single header
#include "json.hpp"     // nlohmann/json single header
#include <pqxx/pqxx>

using json = nlohmann::json;
using namespace std;
using namespace pqxx;

static const string kJwtSecret = "lab_equipment_system_secret_key_2024";
static const string kPublicDir = "./public";
static const int    kPort      = 8080;

// ---------- PostgreSQL connection string (use the credentials you confirmed) ----------
static const string PG_CONN_STR = "host=localhost port=5432 dbname=labdb user=postgres password=P@cis2025";

std::mutex g_db_mu; // protect DB operations if you share connection (we use new txn per request though)

/* -------------------- Tiny base64url & naive HMAC (demo) ------------------ */
static const string kB64 =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

string base64_encode(const string &in) {
    string out;
    int val = 0, valb = -6;
    for (unsigned char c : in) {
        val = (val << 8) + c;
        valb += 8;
        while (valb >= 0) {
            out.push_back(kB64[(val >> valb) & 0x3F]);
            valb -= 6;
        }
    }
    if (valb > -6) out.push_back(kB64[((val << 8) >> (valb + 8)) & 0x3F]);
    while (out.size() % 4) out.push_back('=');
    return out;
}
string base64url_encode(const string &in) {
    string b = base64_encode(in);
    for (char &c : b) {
        if (c == '+') c = '-';
        else if (c == '/') c = '_';
    }
    while (!b.empty() && b.back() == '=') b.pop_back();
    return b;
}
uint64_t demo_hmac(const string &payload) {
    return hash<string>{}(kJwtSecret + payload);
}
string to_hex(uint64_t x) {
    stringstream ss; ss << hex << x; return ss.str();
}

/* -------------------- Time helpers (ISO8601) ------------------------------ */
string time_to_iso(time_t t) {
    tm tmv;
#ifdef _WIN32
    gmtime_s(&tmv, &t);
#else
    gmtime_r(&t, &tmv);
#endif
    stringstream ss;
    ss << put_time(&tmv, "%Y-%m-%dT%H:%M:%SZ");
    return ss.str();
}
time_t parse_iso(const string &s) {
    string core = s;
    if (!core.empty() && core.back() == 'Z') core.pop_back();
    tm tmv{}; stringstream ss(core);
    ss >> get_time(&tmv, "%Y-%m-%dT%H:%M:%S");
    if (ss.fail()) return time(nullptr);
#ifdef _WIN32
    return _mkgmtime(&tmv);
#else
    return timegm(&tmv);
#endif
}
time_t now_utc() { return chrono::system_clock::to_time_t(chrono::system_clock::now()); }

/* -------------------- Token (JWT-like) ------------------------------------ */
struct Claims {
    int userId = 0;
    string username;
    string role;
    time_t exp = 0;
};
string gen_token(const Claims &c) {
    json j{
        {"userId", c.userId},
        {"username", c.username},
        {"role", c.role},
        {"exp", c.exp}
    };
    string payload = j.dump();
    string b = base64url_encode(payload);
    string sig = to_hex(demo_hmac(b));
    return b + "." + sig;
}
optional<Claims> verify_token(const string &token) {
    auto pos = token.find('.');
    if (pos == string::npos) return nullopt;
    string b = token.substr(0, pos);
    string sig = token.substr(pos + 1);
    if (to_hex(demo_hmac(b)) != sig) return nullopt;
    string bb = b;
    for (char &c : bb) { if (c == '-') c = '+'; else if (c == '_') c = '/'; }
    while (bb.size() % 4) bb.push_back('=');
    auto decode = [&](const string &in)->string {
        vector<int> T(256, -1); for (int i=0;i<64;i++) T[kB64[i]] = i;
        string out; int val=0, valb=-8;
        for (unsigned char c : in) {
            if (T[c] == -1) break;
            val = (val<<6) + T[c];
            valb += 6;
            if (valb >= 0) {
                out.push_back(char((val>>valb)&0xFF));
                valb -= 8;
            }
        }
        return out;
    };
    string payload = decode(bb);
    json j = json::parse(payload, nullptr, false);
    if (j.is_discarded()) return nullopt;
    Claims c;
    c.userId   = j.value("userId", 0);
    c.username = j.value("username", "");
    c.role     = j.value("role", "");
    c.exp      = j.value("exp", 0);
    if (c.userId <= 0 || now_utc() > c.exp) return nullopt;
    return c;
}

/* -------------------- JSON error helper -------------------- */
void json_error(httplib::Response &res, int status, const string &msg) {
    res.status = status;
    res.set_content(json({{"error", msg}}).dump(), "application/json");
}

/* -------------------- Authorization helpers -------------------- */
// These small helpers were missing previously and caused compile errors when checking roles like:
// if (!is_admin_or_teacher(*cl)) {...}
// They use the Claims structure returned from auth_guard.
bool is_admin(const Claims &c) { return c.role == "admin"; }
bool is_teacher(const Claims &c) { return c.role == "teacher"; }
bool is_admin_or_teacher(const Claims &c) { return c.role == "admin" || c.role == "teacher"; }

/* -------------------- Postgres helpers -------------------- */
// Run a command (no return)
void pg_exec(const string &sql) {
    pqxx::connection conn(PG_CONN_STR);
    pqxx::work w(conn);
    w.exec(sql);
    w.commit();
}
// Helper to escape and quote via pqxx::work::quote
string pg_quote(pqxx::work &w, const string &s) {
    return w.quote(s);
}

// Create tables if not exist
void pg_init_schema() {
    try {
        pqxx::connection conn(PG_CONN_STR);
        pqxx::work w(conn);
        // users
        w.exec(R"(CREATE TABLE IF NOT EXISTS users (
            id SERIAL PRIMARY KEY,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            role TEXT NOT NULL,
            first_name TEXT,
            last_name TEXT,
            created_at TIMESTAMP WITH TIME ZONE NOT NULL
        );)");
        // equipment
        w.exec(R"(CREATE TABLE IF NOT EXISTS equipment (
            id SERIAL PRIMARY KEY,
            name TEXT NOT NULL,
            type TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'available',
            location TEXT,
            specifications TEXT,
            next_available TIMESTAMP WITH TIME ZONE,
            created_by INT REFERENCES users(id),
            created_at TIMESTAMP WITH TIME ZONE NOT NULL,
            maintenance_reason TEXT,
            maintenance_start TIMESTAMP WITH TIME ZONE,
            maintenance_end TIMESTAMP WITH TIME ZONE,
            updated_at TIMESTAMP WITH TIME ZONE
        );)");
        // bookings
        w.exec(R"(CREATE TABLE IF NOT EXISTS bookings (
            id SERIAL PRIMARY KEY,
            user_id INT REFERENCES users(id),
            equipment_id INT REFERENCES equipment(id),
            start_time TIMESTAMP WITH TIME ZONE NOT NULL,
            end_time TIMESTAMP WITH TIME ZONE NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            purpose TEXT,
            created_at TIMESTAMP WITH TIME ZONE NOT NULL
        );)");
        // maintenance_reports
        w.exec(R"(CREATE TABLE IF NOT EXISTS maintenance_reports (
            id SERIAL PRIMARY KEY,
            equipment_id INT REFERENCES equipment(id),
            reporter_user_id INT REFERENCES users(id),
            description TEXT,
            status TEXT NOT NULL DEFAULT 'open',
            created_at TIMESTAMP WITH TIME ZONE NOT NULL,
            updated_at TIMESTAMP WITH TIME ZONE
        );)");
        w.commit();
    } catch (const std::exception &e) {
        cerr << "[FATAL] pg_init_schema failed: " << e.what() << endl;
        throw;
    }
}

// Seed minimal initial data if users empty
void pg_seed_if_empty() {
    try {
        pqxx::connection conn(PG_CONN_STR);
        pqxx::work w(conn);
        pqxx::result r = w.exec("SELECT COUNT(*) FROM users");
        if (!r.empty() && r[0][0].as<int>() == 0) {
            // insert default users (passwords in plaintext like original demo)
            w.exec_params("INSERT INTO users (username,email,password,role,first_name,last_name,created_at) VALUES ($1,$2,$3,$4,$5,$6,NOW())",
                          "admin","admin@lab.edu","admin123","admin","系统","管理员");
            w.exec_params("INSERT INTO users (username,email,password,role,first_name,last_name,created_at) VALUES ($1,$2,$3,$4,$5,$6,NOW())",
                          "teacher1","teacher1@lab.edu","teacher123","teacher","张","老师");
            w.exec_params("INSERT INTO users (username,email,password,role,first_name,last_name,created_at) VALUES ($1,$2,$3,$4,$5,$6,NOW())",
                          "student1","student1@lab.edu","student123","student","李","学生");
            w.exec_params("INSERT INTO users (username,email,password,role,first_name,last_name,created_at) VALUES ($1,$2,$3,$4,$5,$6,NOW())",
                          "professor1","prof1@lab.edu","password","teacher","John","Professor");
        }

        // seed equipment if empty
        r = w.exec("SELECT COUNT(*) FROM equipment");
        if (!r.empty() && r[0][0].as<int>() == 0) {
            // get admin id
            pqxx::result u = w.exec("SELECT id FROM users WHERE username='admin' LIMIT 1");
            int admin_id = u.empty() ? 1 : u[0][0].as<int>();
            time_t now = now_utc();
            string nowiso = time_to_iso(now);
            // Use NOW() in SQL for timestamps
            w.exec_params("INSERT INTO equipment (name,type,status,location,specifications,next_available,created_by,created_at) VALUES ($1,$2,$3,$4,$5,NOW(),$6,NOW())",
                          "数字显微镜","microscope","available","生物实验室","1000倍放大，数字成像",admin_id);
            w.exec_params("INSERT INTO equipment (name,type,status,location,specifications,next_available,created_by,created_at) VALUES ($1,$2,$3,$4,$5,NOW()+ interval '2 hour',$6,NOW())",
                          "高速离心机","centrifuge","in-use","化学实验室","最大6000 RPM，温度控制",admin_id);
            w.exec_params("INSERT INTO equipment (name,type,status,location,specifications,next_available,created_by,created_at) VALUES ($1,$2,$3,$4,$5,NOW(),$6,NOW())",
                          "UV-Vis光谱仪","spectrometer","available","物理实验室","200-800 nm波长范围",admin_id);
            w.exec_params("INSERT INTO equipment (name,type,status,location,specifications,next_available,created_by,created_at) VALUES ($1,$2,'maintenance',$3,$4,NOW()+ interval '24 hour',$5,NOW())",
                          "PCR热循环仪","incubator","基因实验室","96孔板，温度梯度",admin_id);
            // add a couple more
            w.exec_params("INSERT INTO equipment (name,type,status,location,specifications,next_available,created_by,created_at) VALUES ($1,$2,$3,$4,$5,NOW(),$6,NOW())",
                          "电子显微镜","microscope","available","高级实验室","50000倍放大，高分辨率",admin_id);
            w.exec_params("INSERT INTO equipment (name,type,status,location,specifications,next_available,created_by,created_at) VALUES ($1,$2,$3,$4,$5,NOW(),$6,NOW())",
                          "微量离心机","centrifuge","available","生物化学实验室","紧凑设计，高速旋转",admin_id);
        }

        // seed bookings example if empty
        r = w.exec("SELECT COUNT(*) FROM bookings");
        if (!r.empty() && r[0][0].as<int>() == 0) {
            // find teacher1 id and some equipment id
            pqxx::result u = w.exec("SELECT id FROM users WHERE username='teacher1' LIMIT 1");
            int teacher_id = u.empty() ? 2 : u[0][0].as<int>();
            pqxx::result eq = w.exec("SELECT id FROM equipment LIMIT 1");
            int eqid = eq.empty() ? 1 : eq[0][0].as<int>();
            w.exec_params("INSERT INTO bookings (user_id,equipment_id,start_time,end_time,status,purpose,created_at) VALUES ($1,$2,NOW()- interval '1 hour',NOW() + interval '1 hour',$3,$4,NOW())",
                          teacher_id, eqid, "approved", "蛋白质分离实验");
        }

        w.commit();
    } catch (const std::exception &e) {
        cerr << "[ERROR] pg_seed_if_empty: " << e.what() << endl;
        throw;
    }
}

/* -------------------- JSON serializers -------------------- */

json user_public_row(const pqxx::row &r) {
    json j;
    j["id"] = r["id"].as<int>();
    j["username"] = r["username"].c_str();
    j["email"] = r["email"].c_str();
    j["role"] = r["role"].c_str();
    j["firstName"] = r["first_name"].is_null() ? "" : r["first_name"].c_str();
    j["lastName"] = r["last_name"].is_null() ? "" : r["last_name"].c_str();
    j["status"] = "active";
    // keep createdAt as text from DB
    j["createdAt"] = r["created_at"].is_null() ? "" : r["created_at"].c_str();
    return j;
}

json equipment_json_row(const pqxx::row &r) {
    json j;
    j["id"] = r["id"].as<int>();
    j["name"] = r["name"].c_str();
    j["type"] = r["type"].c_str();
    j["status"] = r["status"].c_str();
    j["location"] = r["location"].is_null() ? "" : r["location"].c_str();
    j["specifications"] = r["specifications"].is_null() ? "" : r["specifications"].c_str();
    j["next_available"] = r["next_available"].is_null() ? "" : r["next_available"].c_str();
    j["created_by"] = r["created_by"].is_null() ? 0 : r["created_by"].as<int>();
    j["created_at"] = r["created_at"].is_null() ? "" : r["created_at"].c_str();
    j["maintenance_reason"] = r["maintenance_reason"].is_null() ? "" : r["maintenance_reason"].c_str();
    j["maintenance_start"] = r["maintenance_start"].is_null() ? "" : r["maintenance_start"].c_str();
    j["maintenance_end"] = r["maintenance_end"].is_null() ? "" : r["maintenance_end"].c_str();
    j["updated_at"] = r["updated_at"].is_null() ? "" : r["updated_at"].c_str();
    return j;
}

json booking_json_row(const pqxx::row &r) {
    json j;
    j["id"] = r["id"].as<int>();
    j["user_id"] = r["user_id"].as<int>();
    j["equipment_id"] = r["equipment_id"].as<int>();
    j["start_time"] = r["start_time"].is_null() ? "" : r["start_time"].c_str();
    j["end_time"] = r["end_time"].is_null() ? "" : r["end_time"].c_str();
    j["status"] = r["status"].c_str();
    j["purpose"] = r["purpose"].is_null() ? "" : r["purpose"].c_str();
    j["created_at"] = r["created_at"].is_null() ? "" : r["created_at"].c_str();
    return j;
}

json maintenance_report_json_row(const pqxx::row &r) {
    json j;
    j["id"] = r["id"].as<int>();
    j["equipment_id"] = r["equipment_id"].as<int>();
    j["reporter_user_id"] = r["reporter_user_id"].as<int>();
    j["description"] = r["description"].is_null() ? "" : r["description"].c_str();
    j["status"] = r["status"].c_str();
    j["created_at"] = r["created_at"].is_null() ? "" : r["created_at"].c_str();
    j["updated_at"] = r["updated_at"].is_null() ? "" : r["updated_at"].c_str();
    return j;
}

/* -------------------- Auth helpers -------------------- */
bool get_bearer(const httplib::Request &req, string &out) {
    auto it = req.headers.find("Authorization");
    if (it == req.headers.end()) return false;
    const string &v = it->second;
    const string p = "Bearer ";
    if (v.size() <= p.size() || v.substr(0, p.size()) != p) return false;
    out = v.substr(p.size());
    return true;
}
optional<Claims> auth_guard(const httplib::Request &req, httplib::Response &res) {
    string tok;
    if (!get_bearer(req, tok)) { json_error(res, 401, "访问令牌必填"); return nullopt; }
    auto cl = verify_token(tok);
    if (!cl) { json_error(res, 403, "无效令牌"); return nullopt; }
    // Optionally we could verify role from DB too; token contains role
    return cl;
}

/* -------------------- Main server & routes -------------------- */
int main() {
    ios::sync_with_stdio(false);

    // Initialize DB schema and seed
    pg_init_schema();
    pg_seed_if_empty();

    httplib::Server svr;

    // Static files
    if (!svr.set_mount_point("/", kPublicDir.c_str())) {
        cerr << "[WARN] Failed to mount ./public. Make sure directory exists.\n";
    }

    // Serve same pages as original
    svr.Get("/", [](const httplib::Request&, httplib::Response& res){
        std::ifstream f(kPublicDir + "/login-complete.html", ios::binary);
        if (!f) { res.status=404; res.set_content("not found","text/plain"); return; }
        std::stringstream buf; buf << f.rdbuf();
        res.set_content(buf.str(), "text/html; charset=utf-8");
    });
    svr.Get("/dashboard", [](const httplib::Request&, httplib::Response& res){
        std::ifstream f(kPublicDir + "/dashboard.html", ios::binary);
        if (!f) { res.status=404; res.set_content("not found","text/plain"); return; }
        std::stringstream buf; buf << f.rdbuf();
        res.set_content(buf.str(), "text/html; charset=utf-8");
    });
    svr.Get("/equipment", [](const httplib::Request&, httplib::Response& res){
        std::ifstream f(kPublicDir + "/equipment.html", ios::binary);
        if (!f) { res.status=404; res.set_content("not found","text/plain"); return; }
        std::stringstream buf; buf << f.rdbuf();
        res.set_content(buf.str(), "text/html; charset=utf-8");
    });

    /* ---------------- Authentication / Accounts ---------------- */
    svr.Post("/api/register", [](const httplib::Request& req, httplib::Response& res){
        json body = json::parse(req.body, nullptr, false);
        if (body.is_discarded()) { json_error(res, 400, "无效JSON"); return; }
        string username = body.value("username", "");
        string email    = body.value("email", "");
        string password = body.value("password", "");
        string role     = body.value("role", "");
        string first    = body.value("firstName", "");
        string last     = body.value("lastName", "");
        if (username.empty() || email.empty() || password.empty() || role.empty()) {
            json_error(res, 400, "所有字段都是必填的"); return;
        }
        try {
            pqxx::connection conn(PG_CONN_STR);
            pqxx::work w(conn);
            // check exists
            pqxx::result r = w.exec_params("SELECT id FROM users WHERE username=$1 OR email=$2", username, email);
            if (!r.empty()) { json_error(res,400,"用户名或邮箱已存在"); return; }
            pqxx::result ins = w.exec_params("INSERT INTO users (username,email,password,role,first_name,last_name,created_at) VALUES ($1,$2,$3,$4,$5,$6,NOW()) RETURNING id",
                                             username,email,password,role,first,last);
            int uid = ins[0]["id"].as<int>();
            w.commit();
            Claims c{uid, username, role, now_utc()+24*60*60};
            string token = gen_token(c);
            res.set_content(json{
                {"message","用户注册成功"},
                {"token", token},
                {"user", {{"id",uid},{"username",username},{"email",email},{"role",role},{"firstName",first},{"lastName",last}}}
            }.dump(), "application/json");
        } catch (const exception &e) {
            json_error(res,500,e.what());
        }
    });

    svr.Post("/api/login", [](const httplib::Request& req, httplib::Response& res){
        json body = json::parse(req.body, nullptr, false);
        if (body.is_discarded()) { json_error(res, 400, "无效JSON"); return; }
        string username = body.value("username", "");
        string password = body.value("password", "");
        string role_req = body.value("role", "");
        if (username.empty() || password.empty()) { json_error(res, 400, "用户名和密码是必填的"); return; }
        try {
            pqxx::connection conn(PG_CONN_STR);
            pqxx::work w(conn);
            pqxx::result r = w.exec_params("SELECT id,username,email,password,role,first_name,last_name FROM users WHERE username=$1", username);
            if (r.empty()) { json_error(res,401,"无效的用户名或密码"); return; }
            auto row = r[0];
            string pwd = row["password"].c_str();
            string role = row["role"].c_str();
            if (!role_req.empty() && role != role_req) { json_error(res,401,"角色不匹配"); return; }
            if (pwd != password) { json_error(res,401,"无效的用户名或密码"); return; }
            int uid = row["id"].as<int>();
            Claims c{uid, row["username"].c_str(), role, now_utc()+24*60*60};
            string token = gen_token(c);
            res.set_content(json{
                {"message","登录成功"},
                {"token", token},
                {"user", {{"id",uid},{"username",row["username"].c_str()},{"email",row["email"].c_str()},
                          {"role",role},{"firstName",row["first_name"].is_null()?"":row["first_name"].c_str()},
                          {"lastName",row["last_name"].is_null()?"":row["last_name"].c_str()}}}
            }.dump(), "application/json");
        } catch (const exception &e) {
            json_error(res,500,e.what());
        }
    });

    /* ---------------- Equipment --------------------- */
    svr.Get("/api/equipment/types", [](const httplib::Request& req, httplib::Response& res){
        auto cl = auth_guard(req,res); if(!cl) return;
        json types = json::array({
            {{"value","microscope"},{"label","显微镜"},{"icon","microscope"}},
            {{"value","centrifuge"},{"label","离心机"},{"icon","redo"}},
            {{"value","spectrometer"},{"label","光谱仪"},{"icon","chart-line"}},
            {{"value","incubator"},{"label","培养箱"},{"icon","temperature-high"}},
            {{"value","analyzer"},{"label","分析仪"},{"icon","vial"}},
            {{"value","chromatograph"},{"label","色谱仪"},{"icon","wave-square"}},
            {{"value","pcr"},{"label","PCR仪"},{"icon","thermometer"}},
            {{"value","balance"},{"label","天平"},{"icon","balance-scale"}}
        });
        res.set_content(json{{"types", types}}.dump(), "application/json");
    });

    svr.Get("/api/equipment", [](const httplib::Request& req, httplib::Response& res){
        auto cl = auth_guard(req, res); if (!cl) return;

        string q_search  = req.get_param_value("search");
        string q_type    = req.get_param_value("type");
        string q_status  = req.get_param_value("status");
        string sortKey   = req.get_param_value("sort");
        if (sortKey.empty()) sortKey = "name";

        vector<json> out;
        try {
            pqxx::connection conn(PG_CONN_STR);
            pqxx::work w(conn);
            string query = "SELECT e.*, u.username AS created_by_name FROM equipment e LEFT JOIN users u ON e.created_by = u.id WHERE 1=1 ";
            if (!q_search.empty()) {
                string esc = "%" + q_search + "%";
                query += " AND (LOWER(e.name) LIKE " + w.quote(esc) + " OR LOWER(e.location) LIKE " + w.quote(esc) + ")";
            }
            if (!q_type.empty()) query += " AND e.type = " + w.quote(q_type);
            if (!q_status.empty()) query += " AND e.status = " + w.quote(q_status);
            if (sortKey=="type") query += " ORDER BY e.type";
            else if (sortKey=="status") query += " ORDER BY e.status";
            else if (sortKey=="location") query += " ORDER BY e.location";
            else query += " ORDER BY e.name";
            pqxx::result R = w.exec(query);
            for (auto row : R) out.push_back(equipment_json_row(row));
        } catch (const exception &e) {
            json_error(res,500,e.what());
            return;
        }

        res.set_content(json{{"equipment", out}, {"total",(int)out.size()}}.dump(), "application/json");
    });

    svr.Get(R"(/api/equipment/(\d+))", [](const httplib::Request& req, httplib::Response& res){
        auto cl = auth_guard(req, res); if (!cl) return;
        int id = stoi(req.matches[1].str());
        try {
            pqxx::connection conn(PG_CONN_STR);
            pqxx::work w(conn);
            pqxx::result r = w.exec_params("SELECT * FROM equipment WHERE id=$1", id);
            if (r.empty()) { json_error(res,404,"设备未找到"); return; }
            res.set_content(equipment_json_row(r[0]).dump(), "application/json");
        } catch (const exception &e) { json_error(res,500,e.what()); }
    });

    svr.Post("/api/equipment", [](const httplib::Request& req, httplib::Response& res){
        auto cl = auth_guard(req, res); if (!cl) return;
        // use helper to check roles
        if (!is_admin_or_teacher(*cl)) { json_error(res,403,"权限不足"); return; }

        json body = json::parse(req.body, nullptr, false);
        if (body.is_discarded()) { json_error(res, 400, "无效JSON"); return; }
        string name = body.value("name","");
        string type = body.value("type","");
        string location = body.value("location","");
        string specifications = body.value("specifications","");
        string status = body.value("status","available");
        if (name.empty() || type.empty() || location.empty()) { json_error(res,400,"设备名称、类型和位置是必填的"); return; }
        try {
            pqxx::connection conn(PG_CONN_STR);
            pqxx::work w(conn);
            pqxx::result r = w.exec_params(
                "INSERT INTO equipment (name,type,status,location,specifications,next_available,created_by,created_at) VALUES ($1,$2,$3,$4,$5,NOW(),$6,NOW()) RETURNING id",
                name,type,status,location,specifications, (*cl).userId
            );
            int id = r[0]["id"].as<int>();
            w.commit();
            // return created equipment row
            pqxx::work w2(conn);
            pqxx::result created = w2.exec_params("SELECT * FROM equipment WHERE id=$1", id);
            res.status = 201;
            res.set_content(json{{"message","设备添加成功"},{"equipment", equipment_json_row(created[0])}}.dump(), "application/json");
        } catch (const exception &e) { json_error(res,500,e.what()); }
    });

    svr.Put(R"(/api/equipment/(\d+))", [](const httplib::Request& req, httplib::Response& res){
        auto cl = auth_guard(req, res); if (!cl) return;
        if (!is_admin_or_teacher(*cl)) { json_error(res,403,"权限不足"); return; }
        int id = stoi(req.matches[1].str());
        json body = json::parse(req.body, nullptr, false);
        if (body.is_discarded()) { json_error(res,400,"无效JSON"); return; }
        try {
            pqxx::connection conn(PG_CONN_STR);
            pqxx::work w(conn);
            // build update
            vector<string> parts;
            vector<string> binds;  // we will use exec_params simply
            // simpler: use exec with quote for each provided field
            if (body.contains("name")) w.exec_params("UPDATE equipment SET name=$1 WHERE id=$2", body["name"].get<string>(), id);
            if (body.contains("type")) w.exec_params("UPDATE equipment SET type=$1 WHERE id=$2", body["type"].get<string>(), id);
            if (body.contains("location")) w.exec_params("UPDATE equipment SET location=$1 WHERE id=$2", body["location"].get<string>(), id);
            if (body.contains("specifications")) w.exec_params("UPDATE equipment SET specifications=$1 WHERE id=$2", body["specifications"].get<string>(), id);
            if (body.contains("status")) w.exec_params("UPDATE equipment SET status=$1 WHERE id=$2", body["status"].get<string>(), id);
            w.exec_params("UPDATE equipment SET updated_at=NOW() WHERE id=$1", id);
            w.commit();
            pqxx::work w2(conn);
            pqxx::result r = w2.exec_params("SELECT * FROM equipment WHERE id=$1", id);
            if (r.empty()) { json_error(res,404,"设备未找到"); return; }
            res.set_content(json{{"message","设备更新成功"},{"equipment",equipment_json_row(r[0])}}.dump(), "application/json");
        } catch (const exception &e) { json_error(res,500,e.what()); }
    });

    // Delete equipment: check bookings
    svr.Delete(R"(/api/equipment/(\d+))", [](const httplib::Request& req, httplib::Response& res){
        auto cl = auth_guard(req, res); if (!cl) return;
        if (!is_admin(*cl)) { json_error(res,403,"权限不足，只有管理员可以删除设备"); return; }
        int id = stoi(req.matches[1].str());
        try {
            pqxx::connection conn(PG_CONN_STR);
            pqxx::work w(conn);
            // check active bookings
            pqxx::result r = w.exec_params("SELECT COUNT(*) FROM bookings WHERE equipment_id=$1 AND status IN ('pending','approved')", id);
            int cnt = r[0][0].as<int>();
            if (cnt>0) { json_error(res,400,"该设备有未完成的预约，无法删除"); return; }
            // fetch before delete
            pqxx::result er = w.exec_params("SELECT * FROM equipment WHERE id=$1", id);
            if (er.empty()) { json_error(res,404,"设备未找到"); return; }
            w.exec_params("DELETE FROM equipment WHERE id=$1", id);
            w.commit();
            res.set_content(json{{"message","设备删除成功"},{"equipment", equipment_json_row(er[0])}}.dump(), "application/json");
        } catch (const exception &e) { json_error(res,500,e.what()); }
    });

    // maintenance endpoints
    svr.Put(R"(/api/equipment/(\d+)/maintenance)", [](const httplib::Request& req, httplib::Response& res){
        auto cl = auth_guard(req, res); if (!cl) return;
        if (!is_admin_or_teacher(*cl)) { json_error(res,403,"权限不足"); return; }
        int id = stoi(req.matches[1].str());
        json body = json::parse(req.body, nullptr, false);
        string reason = body.value("maintenanceReason","");
        int estimatedHours = body.value("estimatedDuration", 24);
        try {
            pqxx::connection conn(PG_CONN_STR);
            pqxx::work w(conn);
            pqxx::result r = w.exec_params("SELECT * FROM equipment WHERE id=$1", id);
            if (r.empty()) { json_error(res,404,"设备未找到"); return; }
            w.exec_params("UPDATE equipment SET status='maintenance', next_available=NOW()+ ($2 || ' hours')::interval, maintenance_reason=$1, maintenance_start=NOW(), updated_at=NOW() WHERE id=$3",
                          reason, to_string(estimatedHours), id);
            w.commit();
            pqxx::work w2(conn);
            pqxx::result r2 = w2.exec_params("SELECT * FROM equipment WHERE id=$1", id);
            res.set_content(json{{"message","设备已设置为维护状态"},{"equipment",equipment_json_row(r2[0])}}.dump(), "application/json");
        } catch (const exception &e) { json_error(res,500,e.what()); }
    });

    svr.Put(R"(/api/equipment/(\d+)/complete-maintenance)", [](const httplib::Request& req, httplib::Response& res){
        auto cl = auth_guard(req, res); if (!cl) return;
        if (!is_admin_or_teacher(*cl)) { json_error(res,403,"权限不足"); return; }
        int id = stoi(req.matches[1].str());
        try {
            pqxx::connection conn(PG_CONN_STR);
            pqxx::work w(conn);
            pqxx::result r = w.exec_params("SELECT status FROM equipment WHERE id=$1", id);
            if (r.empty()) { json_error(res,404,"设备未找到"); return; }
            string st = r[0]["status"].c_str();
            if (st != "maintenance") { json_error(res,400,"设备不在维护状态"); return; }
            w.exec_params("UPDATE equipment SET status='available', next_available=NOW(), maintenance_end=NOW(), updated_at=NOW() WHERE id=$1", id);
            w.commit();
            pqxx::work w2(conn);
            pqxx::result r2 = w2.exec_params("SELECT * FROM equipment WHERE id=$1", id);
            res.set_content(json{{"message","设备维护完成"},{"equipment",equipment_json_row(r2[0])}}.dump(), "application/json");
        } catch (const exception &e) { json_error(res,500,e.what()); }
    });

    svr.Put(R"(/api/equipment/(\d+)/return)", [](const httplib::Request& req, httplib::Response& res){
        auto cl = auth_guard(req, res); if (!cl) return;
        if (!is_admin_or_teacher(*cl)) { json_error(res,403,"权限不足"); return; }
        int id = stoi(req.matches[1].str());
        try {
            pqxx::connection conn(PG_CONN_STR);
            pqxx::work w(conn);
            pqxx::result r = w.exec_params("SELECT * FROM equipment WHERE id=$1", id);
            if (r.empty()) { json_error(res,404,"设备未找到"); return; }
            w.exec_params("UPDATE equipment SET status='available', next_available=NOW(), updated_at=NOW() WHERE id=$1", id);
            w.commit();
            pqxx::work w2(conn);
            pqxx::result r2 = w2.exec_params("SELECT * FROM equipment WHERE id=$1", id);
            res.set_content(json{{"message","设备退换成功"},{"equipment",equipment_json_row(r2[0])}}.dump(), "application/json");
        } catch (const exception &e) { json_error(res,500,e.what()); }
    });

    /* ---------------- Bookings ---------------------- */
    svr.Post("/api/bookings", [](const httplib::Request& req, httplib::Response& res){
        auto cl = auth_guard(req, res); if (!cl) return;
        json body = json::parse(req.body, nullptr, false);
        if (body.is_discarded()) { json_error(res, 400, "无效JSON"); return; }
        int equipmentId = body.value("equipmentId", 0);
        string startStr = body.value("startTime", "");
        string endStr   = body.value("endTime", "");
        string purpose  = body.value("purpose", "");
        if (equipmentId<=0 || startStr.empty() || endStr.empty()) {
            json_error(res,400,"设备ID、开始时间和结束时间是必填的"); return;
        }
        time_t start = parse_iso(startStr);
        time_t end   = parse_iso(endStr);
        try {
            pqxx::connection conn(PG_CONN_STR);
            pqxx::work w(conn);
            pqxx::result er = w.exec_params("SELECT status FROM equipment WHERE id=$1", equipmentId);
            if (er.empty()) { json_error(res,404,"设备未找到"); return; }
            string est = er[0]["status"].c_str();
            if (est != "available") { json_error(res,400,"设备当前不可用"); return; }
            pqxx::result r = w.exec_params("INSERT INTO bookings (user_id,equipment_id,start_time,end_time,status,purpose,created_at) VALUES ($1,$2,$3,$4,$5,$6,NOW()) RETURNING id",
                                           (*cl).userId, equipmentId, startStr, endStr, string("pending"), purpose);
            int bid = r[0]["id"].as<int>();
            // set equipment to in-use and update next_available
            w.exec_params("UPDATE equipment SET status='in-use', next_available=$1 WHERE id=$2", endStr, equipmentId);
            w.commit();
            res.status = 201;
            res.set_content(json{{"message","设备预约成功"},{"bookingId",bid}}.dump(), "application/json");
        } catch (const exception &e) { json_error(res,500,e.what()); }
    });

    svr.Get("/api/my-bookings", [](const httplib::Request& req, httplib::Response& res){
        auto cl = auth_guard(req, res); if (!cl) return;
        vector<json> arr;
        try {
            pqxx::connection conn(PG_CONN_STR);
            pqxx::work w(conn);
            pqxx::result r = w.exec_params("SELECT * FROM bookings WHERE user_id=$1", (*cl).userId);
            for (auto row : r) {
                json jb = booking_json_row(row);
                // find equipment
                pqxx::result eq = w.exec_params("SELECT name,type FROM equipment WHERE id=$1", row["equipment_id"].as<int>());
                if (!eq.empty()) {
                    jb["equipment_name"] = eq[0]["name"].c_str();
                    jb["equipment_type"] = eq[0]["type"].c_str();
                } else { jb["equipment_name"] = "未知设备"; jb["equipment_type"] = "unknown"; }
                arr.push_back(jb);
            }
            sort(arr.begin(), arr.end(), [](const json& a, const json& b){
                return a["created_at"].get<string>() > b["created_at"].get<string>();
            });
            res.set_content(json{{"bookings",arr}}.dump(), "application/json");
        } catch (const exception &e) { json_error(res,500,e.what()); }
    });

    svr.Put(R"(/api/bookings/(\d+)/cancel)", [](const httplib::Request& req, httplib::Response& res){
        auto cl = auth_guard(req, res); if (!cl) return;
        int id = stoi(req.matches[1].str());
        try {
            pqxx::connection conn(PG_CONN_STR);
            pqxx::work w(conn);
            // verify booking belongs to user
            pqxx::result r = w.exec_params("SELECT * FROM bookings WHERE id=$1 AND user_id=$2", id, (*cl).userId);
            if (r.empty()) { json_error(res,404,"预约未找到"); return; }
            string status = r[0]["status"].c_str();
            if (!(status=="pending" || status=="approved")) { json_error(res,400,"该预约无法取消"); return; }
            w.exec_params("UPDATE bookings SET status='cancelled' WHERE id=$1", id);
            // maybe update equipment's availability if no other approved bookings
            int eqid = r[0]["equipment_id"].as<int>();
            pqxx::result other = w.exec_params("SELECT COUNT(*) FROM bookings WHERE equipment_id=$1 AND id!=$2 AND status IN ('pending','approved')", eqid, id);
            int othercnt = other[0][0].as<int>();
            if (othercnt==0) w.exec_params("UPDATE equipment SET status='available', next_available=NOW() WHERE id=$1", eqid);
            w.commit();
            // return updated booking
            pqxx::work w2(conn);
            pqxx::result br = w2.exec_params("SELECT * FROM bookings WHERE id=$1", id);
            res.set_content(json{{"message","预约取消成功"},{"booking",booking_json_row(br[0])}}.dump(), "application/json");
        } catch (const exception &e) { json_error(res,500,e.what()); }
    });

    svr.Delete(R"(/api/bookings/(\d+))", [](const httplib::Request& req, httplib::Response& res){
        auto cl = auth_guard(req, res); if (!cl) return;
        if (!is_admin_or_teacher(*cl)) { json_error(res,403,"权限不足"); return; }
        int id = stoi(req.matches[1].str());
        try {
            pqxx::connection conn(PG_CONN_STR);
            pqxx::work w(conn);
            pqxx::result r = w.exec_params("SELECT * FROM bookings WHERE id=$1", id);
            if (r.empty()) { json_error(res,404,"预约未找到"); return; }
            json bk = booking_json_row(r[0]);
            w.exec_params("DELETE FROM bookings WHERE id=$1", id);
            w.commit();
            res.set_content(json{{"message","预约删除成功"},{"booking",bk}}.dump(), "application/json");
        } catch (const exception &e) { json_error(res,500,e.what()); }
    });

    /* ---------------- Admin / Users ------------------------- */
    svr.Get("/api/users", [](const httplib::Request& req, httplib::Response& res){
        auto cl = auth_guard(req, res); if (!cl) return;
        if (!is_admin(*cl)) { json_error(res,403,"权限不足"); return; }
        try {
            pqxx::connection conn(PG_CONN_STR);
            pqxx::work w(conn);
            pqxx::result r = w.exec("SELECT id,username,email,role,first_name,last_name,created_at FROM users");
            json arr = json::array();
            for (auto row : r) {
                json u;
                u["id"] = row["id"].as<int>();
                u["username"] = row["username"].c_str();
                u["email"] = row["email"].c_str();
                u["role"] = row["role"].c_str();
                u["firstName"] = row["first_name"].is_null() ? "" : row["first_name"].c_str();
                u["lastName"] = row["last_name"].is_null() ? "" : row["last_name"].c_str();
                u["createdAt"] = row["created_at"].is_null() ? "" : row["created_at"].c_str();
                arr.push_back(u);
            }
            res.set_content(json{{"users",arr}}.dump(), "application/json");
        } catch (const exception &e) { json_error(res,500,e.what()); }
    });

    svr.Delete(R"(/api/users/(\d+))", [](const httplib::Request& req, httplib::Response& res){
        auto cl = auth_guard(req, res); if (!cl) return;
        if (!is_admin(*cl)) { json_error(res,403,"权限不足"); return; }
        int id = stoi(req.matches[1].str());
        if (id == (*cl).userId) { json_error(res,400,"不能删除自己的账户"); return; }
        try {
            pqxx::connection conn(PG_CONN_STR);
            pqxx::work w(conn);
            pqxx::result b = w.exec_params("SELECT COUNT(*) FROM bookings WHERE user_id=$1 AND status IN ('pending','approved')", id);
            if (!b.empty() && b[0][0].as<int>()>0) { json_error(res,400,"该用户有未完成的预约，无法删除"); return; }
            pqxx::result r = w.exec_params("SELECT id,username,email FROM users WHERE id=$1", id);
            if (r.empty()) { json_error(res,404,"用户未找到"); return; }
            json user = { {"id", r[0]["id"].as<int>()}, {"username", r[0]["username"].c_str()}, {"email", r[0]["email"].c_str()} };
            w.exec_params("DELETE FROM users WHERE id=$1", id);
            w.commit();
            res.set_content(json{{"message","用户删除成功"},{"user",user}}.dump(), "application/json");
        } catch (const exception &e) { json_error(res,500,e.what()); }
    });

    svr.Put(R"(/api/users/(\d+)/role)", [](const httplib::Request& req, httplib::Response& res){
        auto cl = auth_guard(req, res); if (!cl) return;
        if (!is_admin(*cl)) { json_error(res,403,"权限不足"); return; }
        int id = stoi(req.matches[1].str());
        json body = json::parse(req.body, nullptr, false);
        string role = body.value("role","");
        if (!(role=="admin"||role=="teacher"||role=="student")) { json_error(res,400,"无效的角色"); return; }
        if (id == (*cl).userId) { json_error(res,400,"不能修改自己的角色"); return; }
        try {
            pqxx::connection conn(PG_CONN_STR);
            pqxx::work w(conn);
            pqxx::result r = w.exec_params("SELECT id,username FROM users WHERE id=$1", id);
            if (r.empty()) { json_error(res,404,"用户未找到"); return; }
            w.exec_params("UPDATE users SET role=$1 WHERE id=$2", role, id);
            w.commit();
            res.set_content(json{{"message","用户角色更新成功"},{"user", json{{"id",id},{"username",r[0]["username"].c_str()},{"role",role}}}}.dump(), "application/json");
        } catch (const exception &e) { json_error(res,500,e.what()); }
    });

    svr.Post("/api/admin/users", [](const httplib::Request& req, httplib::Response& res){
        auto cl = auth_guard(req, res); if (!cl) return;
        if (!is_admin(*cl)) { json_error(res,403,"权限不足"); return; }
        json body = json::parse(req.body, nullptr, false);
        string username = body.value("username","");
        string email = body.value("email","");
        string password = body.value("password","");
        string role = body.value("role","");
        string first = body.value("firstName","");
        string last = body.value("lastName","");
        if (username.empty()||email.empty()||password.empty()||role.empty()) { json_error(res,400,"所有字段都是必填的"); return; }
        if (!(role=="admin"||role=="teacher"||role=="student")) { json_error(res,400,"无效的角色"); return; }
        try {
            pqxx::connection conn(PG_CONN_STR);
            pqxx::work w(conn);
            pqxx::result ex = w.exec_params("SELECT id FROM users WHERE username=$1 OR email=$2", username, email);
            if (!ex.empty()) { json_error(res,400,"用户名或邮箱已存在"); return; }
            pqxx::result r = w.exec_params("INSERT INTO users (username,email,password,role,first_name,last_name,created_at) VALUES ($1,$2,$3,$4,$5,$6,NOW()) RETURNING id",
                                           username,email,password,role,first,last);
            int id = r[0]["id"].as<int>();
            w.commit();
            res.status = 201;
            res.set_content(json{{"message","用户创建成功"},{"user", json{{"id",id},{"username",username},{"email",email},{"role",role},{"firstName",first},{"lastName",last},{"createdAt",time_to_iso(now_utc())}}}}.dump(), "application/json");
        } catch (const exception &e) { json_error(res,500,e.what()); }
    });

    svr.Get("/api/admin/bookings", [](const httplib::Request& req, httplib::Response& res){
        auto cl = auth_guard(req, res); if (!cl) return;
        if (!is_admin_or_teacher(*cl)) { json_error(res,403,"权限不足"); return; }
        try {
            pqxx::connection conn(PG_CONN_STR);
            pqxx::work w(conn);
            pqxx::result r = w.exec("SELECT * FROM bookings ORDER BY created_at DESC");
            json arr = json::array();
            for (auto row : r) {
                json jb = booking_json_row(row);
                pqxx::result eq = w.exec_params("SELECT name,type FROM equipment WHERE id=$1", row["equipment_id"].as<int>());
                pqxx::result us = w.exec_params("SELECT username,email FROM users WHERE id=$1", row["user_id"].as<int>());
                jb["equipment_name"] = eq.empty() ? "未知设备" : eq[0]["name"].c_str();
                jb["equipment_type"] = eq.empty() ? "unknown" : eq[0]["type"].c_str();
                jb["user_name"] = us.empty() ? "未知用户" : us[0]["username"].c_str();
                jb["user_email"] = us.empty() ? "未知邮箱" : us[0]["email"].c_str();
                arr.push_back(jb);
            }
            res.set_content(json{{"bookings",arr}}.dump(), "application/json");
        } catch (const exception &e) { json_error(res,500,e.what()); }
    });

    svr.Put(R"(/api/admin/bookings/(\d+)/status)", [](const httplib::Request& req, httplib::Response& res){
        auto cl = auth_guard(req, res); if (!cl) return;
        if (!is_admin_or_teacher(*cl)) { json_error(res,403,"权限不足"); return; }
        int id = stoi(req.matches[1].str());
        json body = json::parse(req.body, nullptr, false);
        string status = body.value("status","");
        vector<string> valid = {"pending","approved","rejected","completed"};
        if (find(valid.begin(), valid.end(), status)==valid.end()) { json_error(res,400,"无效的状态"); return; }
        try {
            pqxx::connection conn(PG_CONN_STR);
            pqxx::work w(conn);
            pqxx::result r = w.exec_params("SELECT * FROM bookings WHERE id=$1", id);
            if (r.empty()) { json_error(res,404,"预约未找到"); return; }
            string old = r[0]["status"].c_str();
            w.exec_params("UPDATE bookings SET status=$1 WHERE id=$2", status, id);
            int eqid = r[0]["equipment_id"].as<int>();
            if (status=="approved") {
                w.exec_params("UPDATE equipment SET status='in-use', next_available=$1 WHERE id=$2", r[0]["end_time"].c_str(), eqid);
            } else if (status=="completed") {
                pqxx::result other = w.exec_params("SELECT COUNT(*) FROM bookings WHERE equipment_id=$1 AND id!=$2 AND status='approved'", eqid, id);
                int othercnt = other[0][0].as<int>();
                if (othercnt==0) w.exec_params("UPDATE equipment SET status='available', next_available=NOW() WHERE id=$1", eqid);
            } else if (status=="rejected" && old=="approved") {
                pqxx::result other = w.exec_params("SELECT COUNT(*) FROM bookings WHERE equipment_id=$1 AND id!=$2 AND status='approved'", eqid, id);
                int othercnt = other[0][0].as<int>();
                if (othercnt==0) w.exec_params("UPDATE equipment SET status='available', next_available=NOW() WHERE id=$1", eqid);
            }
            w.commit();
            pqxx::work w2(conn);
            pqxx::result br = w2.exec_params("SELECT * FROM bookings WHERE id=$1", id);
            res.set_content(json{{"message","预约状态更新成功"},{"booking",booking_json_row(br[0])}}.dump(), "application/json");
        } catch (const exception &e) { json_error(res,500,e.what()); }
    });

    svr.Get("/api/admin/stats", [](const httplib::Request& req, httplib::Response& res){
        auto cl = auth_guard(req, res); if (!cl) return;
        if (!is_admin_or_teacher(*cl)) { json_error(res,403,"权限不足"); return; }
        try {
            pqxx::connection conn(PG_CONN_STR);
            pqxx::work w(conn);
            int eq_total = w.exec("SELECT COUNT(*) FROM equipment")[0][0].as<int>();
            int eq_avail = w.exec("SELECT COUNT(*) FROM equipment WHERE status='available'")[0][0].as<int>();
            int eq_inuse = w.exec("SELECT COUNT(*) FROM equipment WHERE status='in-use'")[0][0].as<int>();
            int eq_maint = w.exec("SELECT COUNT(*) FROM equipment WHERE status='maintenance'")[0][0].as<int>();
            int u_total = w.exec("SELECT COUNT(*) FROM users")[0][0].as<int>();
            int u_admin = w.exec("SELECT COUNT(*) FROM users WHERE role='admin'")[0][0].as<int>();
            int u_teacher = w.exec("SELECT COUNT(*) FROM users WHERE role='teacher'")[0][0].as<int>();
            int u_student = w.exec("SELECT COUNT(*) FROM users WHERE role='student'")[0][0].as<int>();
            int b_total = w.exec("SELECT COUNT(*) FROM bookings")[0][0].as<int>();
            auto bc = [&](const string &s){ return w.exec_params("SELECT COUNT(*) FROM bookings WHERE status=$1", s)[0][0].as<int>(); };
            json stats = {
                {"equipment", {{"total",eq_total},{"available",eq_avail},{"inUse",eq_inuse},{"maintenance",eq_maint}}},
                {"users",     {{"total",u_total},{"admins",u_admin},{"teachers",u_teacher},{"students",u_student}}},
                {"bookings",  {{"total",b_total},{"pending",bc("pending")},{"approved",bc("approved")},
                               {"completed",bc("completed")},{"cancelled",bc("cancelled")}}}
            };
            res.set_content(json{{"stats",stats}}.dump(), "application/json");
        } catch (const exception &e) { json_error(res,500,e.what()); }
    });

    svr.Get("/api/admin/analytics", [](const httplib::Request& req, httplib::Response& res){
        auto cl = auth_guard(req, res); if (!cl) return;
        if (!is_admin_or_teacher(*cl)) { json_error(res,403,"权限不足"); return; }
        try {
            pqxx::connection conn(PG_CONN_STR);
            pqxx::work w(conn);
            pqxx::result r = w.exec("SELECT type, COUNT(*) FROM equipment GROUP BY type");
            json equipmentByType;
            for (auto row : r) equipmentByType[row["type"].c_str()] = row[1].as<int>();
            // usage
            pqxx::result usage = w.exec("SELECT e.name, COUNT(b.*) as cnt FROM bookings b JOIN equipment e ON b.equipment_id=e.id GROUP BY e.name ORDER BY cnt DESC");
            vector<pair<string,int>> v;
            for (auto row : usage) v.emplace_back(string(row["name"].c_str()), row[1].as<int>());
            if (v.size()>5) v.resize(5);
            json popular = json::array();
            for (auto &p:v) popular.push_back({{"name",p.first},{"count",p.second}});
            json labels = {"Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"};
            json monthly = {{"labels",labels},{"data",json::array({65,59,80,81,56,55,40,45,60,75,80,85})}};
            json statusAgg = {
                {"available", w.exec("SELECT COUNT(*) FROM equipment WHERE status='available'")[0][0].as<int>()},
                {"inUse", w.exec("SELECT COUNT(*) FROM equipment WHERE status='in-use'")[0][0].as<int>()},
                {"maintenance", w.exec("SELECT COUNT(*) FROM equipment WHERE status='maintenance'")[0][0].as<int>()}
            };
            res.set_content(json{
                {"equipmentByType", equipmentByType},
                {"monthlyBookings", monthly},
                {"popularEquipment", popular},
                {"equipmentStatus", statusAgg}
            }.dump(), "application/json");
        } catch (const exception &e) { json_error(res,500,e.what()); }
    });

    /* ---------------- System / Stats -------------- */
    svr.Get("/api/equipment/stats", [](const httplib::Request& req, httplib::Response& res){
        auto cl = auth_guard(req, res); if (!cl) return;
        try {
            pqxx::connection conn(PG_CONN_STR);
            pqxx::work w(conn);
            int total = w.exec("SELECT COUNT(*) FROM equipment")[0][0].as<int>();
            int avail = w.exec("SELECT COUNT(*) FROM equipment WHERE status='available'")[0][0].as<int>();
            int inuse = w.exec("SELECT COUNT(*) FROM equipment WHERE status='in-use'")[0][0].as<int>();
            int maint = w.exec("SELECT COUNT(*) FROM equipment WHERE status='maintenance'")[0][0].as<int>();
            double rate = total>0 ? (100.0*avail/total) : 0.0;
            stringstream ss; ss<<fixed<<setprecision(1)<<rate;
            res.set_content(json{{"total",total},{"available",avail},{"inUse",inuse},{"maintenance",maint},{"availabilityRate", ss.str()}}.dump(), "application/json");
        } catch (const exception &e) { json_error(res,500,e.what()); }
    });

    svr.Get("/api/health", [](const httplib::Request&, httplib::Response& res){
        try {
            pqxx::connection conn(PG_CONN_STR);
            pqxx::work w(conn);
            int u = w.exec("SELECT COUNT(*) FROM users")[0][0].as<int>();
            int e = w.exec("SELECT COUNT(*) FROM equipment")[0][0].as<int>();
            int b = w.exec("SELECT COUNT(*) FROM bookings")[0][0].as<int>();
            res.set_content(json{
                {"status","OK"},
                {"mode","postgres"},
                {"database","PostgreSQL (labdb)"},
                {"timestamp", time_to_iso(now_utc())},
                {"stats", {{"users",u},{"equipment",e},{"bookings",b}}}
            }.dump(), "application/json");
        } catch (const exception &e) { json_error(res,500,e.what()); }
    });

    /* ---------------- Password change (Settings) ----------------
       This endpoint updates user password persistently; after this you can log out and log in with new password.
       Path: PUT /api/users/:id/password  (the frontend must call with Authorization Bearer token)
    ----------------------------------------------------------------*/
    svr.Put(R"(/api/users/(\d+)/password)", [](const httplib::Request& req, httplib::Response& res){
        auto cl = auth_guard(req, res); if (!cl) return;
        int id = stoi(req.matches[1].str());
        // allow user to change own password or admin to change others
        if ((*cl).userId != id && (*cl).role != "admin") { json_error(res,403,"权限不足"); return; }
        json body = json::parse(req.body, nullptr, false);
        if (body.is_discarded()) { json_error(res,400,"无效JSON"); return; }
        string oldpwd = body.value("oldPassword","");
        string newpwd = body.value("newPassword","");
        if (newpwd.empty()) { json_error(res,400,"新密码不能为空"); return; }
        try {
            pqxx::connection conn(PG_CONN_STR);
            pqxx::work w(conn);
            pqxx::result r = w.exec_params("SELECT password FROM users WHERE id=$1", id);
            if (r.empty()) { json_error(res,404,"用户未找到"); return; }
            string cur = r[0]["password"].c_str();
            if ((*cl).role != "admin") { // if not admin verify old password
                if (oldpwd != cur) { json_error(res,401,"旧密码不正确"); return; }
            }
            w.exec_params("UPDATE users SET password=$1 WHERE id=$2", newpwd, id);
            w.commit();
            res.set_content(json{{"message","密码已修改"}}.dump(), "application/json");
        } catch (const exception &e) { json_error(res,500,e.what()); }
    });

    /* ---------------- Maintenance reports ---------------- */
    svr.Post("/api/maintenance_reports", [](const httplib::Request& req, httplib::Response& res){
        auto cl = auth_guard(req,res); if(!cl) return;
        json body = json::parse(req.body, nullptr, false);
        if (body.is_discarded()) { json_error(res,400,"无效JSON"); return; }
        int eqid = body.value("equipmentId",0);
        string desc = body.value("description","");
        if (eqid<=0 || desc.empty()) { json_error(res,400,"设备ID和描述是必填的"); return; }
        try {
            pqxx::connection conn(PG_CONN_STR);
            pqxx::work w(conn);
            pqxx::result r = w.exec_params("INSERT INTO maintenance_reports (equipment_id,reporter_user_id,description,status,created_at,updated_at) VALUES ($1,$2,$3,'open',NOW(),NOW()) RETURNING id",
                                           eqid, (*cl).userId, desc);
            int id = r[0]["id"].as<int>();
            w.commit();
            pqxx::work w2(conn);
            pqxx::result mr = w2.exec_params("SELECT * FROM maintenance_reports WHERE id=$1", id);
            res.status = 201;
            res.set_content(json{{"message","维护上报成功"},{"report", maintenance_report_json_row(mr[0])}}.dump(), "application/json");
        } catch (const exception &e) { json_error(res,500,e.what()); }
    });

    svr.Get("/api/maintenance_reports", [](const httplib::Request& req, httplib::Response& res){
        auto cl = auth_guard(req,res); if(!cl) return;
        try {
            pqxx::connection conn(PG_CONN_STR);
            pqxx::work w(conn);
            pqxx::result r = w.exec("SELECT * FROM maintenance_reports ORDER BY created_at DESC");
            json arr = json::array();
            for (auto row : r) arr.push_back(maintenance_report_json_row(row));
            res.set_content(json{{"maintenance_reports",arr}}.dump(), "application/json");
        } catch (const exception &e) { json_error(res,500,e.what()); }
    });

    svr.Put(R"(/api/maintenance_reports/(\d+))", [](const httplib::Request& req, httplib::Response& res){
        auto cl = auth_guard(req,res); if(!cl) return;
        int id = stoi(req.matches[1].str());
        json body = json::parse(req.body, nullptr, false);
        if (body.is_discarded()) { json_error(res,400,"无效JSON"); return; }
        string status = body.value("status","");
        string desc = body.value("description","");
        try {
            pqxx::connection conn(PG_CONN_STR);
            pqxx::work w(conn);
            pqxx::result r = w.exec_params("SELECT * FROM maintenance_reports WHERE id=$1", id);
            if (r.empty()) { json_error(res,404,"报告未找到"); return; }
            if (!status.empty()) w.exec_params("UPDATE maintenance_reports SET status=$1, updated_at=NOW() WHERE id=$2", status, id);
            if (!desc.empty()) w.exec_params("UPDATE maintenance_reports SET description=$1, updated_at=NOW() WHERE id=$2", desc, id);
            w.commit();
            pqxx::work w2(conn);
            pqxx::result nr = w2.exec_params("SELECT * FROM maintenance_reports WHERE id=$1", id);
            res.set_content(json{{"message","报告更新成功"},{"report",maintenance_report_json_row(nr[0])}}.dump(), "application/json");
        } catch (const exception &e) { json_error(res,500,e.what()); }
    });

    /* ---------------- Start server ---------------- */
    cout << "Static files at: " << kPublicDir << "\n";
    int port = kPort;
    if (!svr.bind_to_port("0.0.0.0", port)) {
        cerr << "[WARN] Port " << port << " busy/denied. Try 3000...\n";
        port = 3000;
        if (!svr.bind_to_port("0.0.0.0", port)) {
            cerr << "[FATAL] bind() failed on 8080 and 3000.\n";
            return 2;
        }
    }
    cout << "Server started at http://127.0.0.1:" << port << "\n";
    svr.listen_after_bind();
    return 0;
}
