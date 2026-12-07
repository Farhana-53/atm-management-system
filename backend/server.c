#include <microhttpd.h>
#include <mysql/mysql.h>
#include <json-c/json.h>
#include <openssl/evp.h>
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define PORT 8080
#define PBKDF2_ITERATIONS 120000
#define SALT_BYTES 16
#define HASH_BYTES 32
#define LOCK_MINUTES 15
#define MAX_BODY 16384

#define TOKEN_BYTES 24
#define TOKEN_HEX_LEN (TOKEN_BYTES * 2)
#define MAX_SESSIONS 128
#define SESSION_TTL_SECONDS 1800

typedef struct {
    char *data;
    size_t size;
} Buffer;

typedef struct {
    int active;
    int account_id;
    char token[TOKEN_HEX_LEN + 1];
    time_t expires_at;
} Session;

static MYSQL *db = NULL;
static Session sessions[MAX_SESSIONS];

static void buffer_free(Buffer *b) {
    if (!b) return;
    free(b->data);
    b->data = NULL;
    b->size = 0;
}

static int buffer_append(Buffer *b, const char *chunk, size_t chunk_len) {
    if (!b || !chunk || chunk_len == 0) return 1;
    if (b->size > MAX_BODY || chunk_len > MAX_BODY - b->size) return 0;

    char *grown = realloc(b->data, b->size + chunk_len + 1);
    if (!grown) return 0;

    b->data = grown;
    memcpy(b->data + b->size, chunk, chunk_len);
    b->size += chunk_len;
    b->data[b->size] = '\0';
    return 1;
}

static void to_hex(const unsigned char *in, size_t n, char *out) {
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[i * 2]     = hex[(in[i] >> 4) & 0x0f];
        out[i * 2 + 1] = hex[in[i] & 0x0f];
    }
    out[n * 2] = '\0';
}

static int from_hex(const char *hex_str, unsigned char *out, size_t expected_len) {
    if (!hex_str || strlen(hex_str) != expected_len * 2) return 0;
    for (size_t i = 0; i < expected_len; i++) {
        unsigned int byte_val = 0;
        if (sscanf(hex_str + (i * 2), "%2x", &byte_val) != 1) return 0;
        out[i] = (unsigned char)byte_val;
    }
    return 1;
}

static int make_pin_hash(const char *pin, char *salt_hex, char *hash_hex) {
    if (!pin || !salt_hex || !hash_hex) return 0;

    unsigned char salt[SALT_BYTES];
    unsigned char hash[HASH_BYTES];

    if (RAND_bytes(salt, SALT_BYTES) != 1) return 0;
    if (PKCS5_PBKDF2_HMAC(pin, (int)strlen(pin),
                          salt, SALT_BYTES,
                          PBKDF2_ITERATIONS, EVP_sha256(),
                          HASH_BYTES, hash) != 1) {
        OPENSSL_cleanse(salt, sizeof(salt));
        return 0;
    }

    to_hex(salt, SALT_BYTES, salt_hex);
    to_hex(hash, HASH_BYTES, hash_hex);

    OPENSSL_cleanse(salt, sizeof(salt));
    OPENSSL_cleanse(hash, sizeof(hash));
    return 1;
}

static int verify_pin(const char *pin, const char *salt_hex, const char *hash_hex) {
    if (!pin || !salt_hex || !hash_hex) return 0;

    unsigned char salt[SALT_BYTES];
    unsigned char expected[HASH_BYTES];
    unsigned char actual[HASH_BYTES];

    if (!from_hex(salt_hex, salt, SALT_BYTES)) return 0;
    if (!from_hex(hash_hex, expected, HASH_BYTES)) {
        OPENSSL_cleanse(salt, sizeof(salt));
        return 0;
    }

    if (PKCS5_PBKDF2_HMAC(pin, (int)strlen(pin),
                          salt, SALT_BYTES,
                          PBKDF2_ITERATIONS, EVP_sha256(),
                          HASH_BYTES, actual) != 1) {
        OPENSSL_cleanse(salt, sizeof(salt));
        OPENSSL_cleanse(expected, sizeof(expected));
        return 0;
    }

    int match = (CRYPTO_memcmp(expected, actual, HASH_BYTES) == 0) ? 1 : 0;

    OPENSSL_cleanse(salt, sizeof(salt));
    OPENSSL_cleanse(expected, sizeof(expected));
    OPENSSL_cleanse(actual, sizeof(actual));
    return match;
}

static int create_session(int account_id, char *out_token) {
    if (account_id <= 0 || !out_token) return 0;

    unsigned char raw[TOKEN_BYTES];
    if (RAND_bytes(raw, TOKEN_BYTES) != 1) return 0;

    char token_hex[TOKEN_HEX_LEN + 1];
    to_hex(raw, TOKEN_BYTES, token_hex);
    OPENSSL_cleanse(raw, sizeof(raw));

    time_t now = time(NULL);
    int slot = -1;

    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (!sessions[i].active || sessions[i].expires_at <= now) {
            slot = i;
            break;
        }
    }
    if (slot == -1) slot = 0;

    sessions[slot].active = 1;
    sessions[slot].account_id = account_id;
    snprintf(sessions[slot].token, sizeof(sessions[slot].token), "%s", token_hex);
    sessions[slot].expires_at = now + SESSION_TTL_SECONDS;
    OPENSSL_cleanse(token_hex, sizeof(token_hex));

    snprintf(out_token, TOKEN_HEX_LEN + 1, "%s", sessions[slot].token);
    return 1;
}

static int authenticate_request(struct MHD_Connection *c, int *out_account_id) {
    if (!c || !out_account_id) return 0;

    const char *auth_hdr = MHD_lookup_connection_value(c, MHD_HEADER_KIND, "Authorization");
    if (!auth_hdr) return 0;

    const char *prefix = "Bearer ";
    size_t prefix_len = strlen(prefix);
    if (strncmp(auth_hdr, prefix, prefix_len) != 0) return 0;

    const char *token = auth_hdr + prefix_len;
    if (strlen(token) != TOKEN_HEX_LEN) return 0;

    time_t now = time(NULL);
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (sessions[i].active && sessions[i].expires_at > now) {
            if (CRYPTO_memcmp(sessions[i].token, token, TOKEN_HEX_LEN) == 0) {
                sessions[i].expires_at = now + SESSION_TTL_SECONDS;
                *out_account_id = sessions[i].account_id;
                return 1;
            }
        }
    }
    return 0;
}

static int send_json(struct MHD_Connection *c, int status, struct json_object *obj) {
    const char *s = json_object_to_json_string(obj);
    struct MHD_Response *r = MHD_create_response_from_buffer(
        strlen(s), (void *)s, MHD_RESPMEM_MUST_COPY
    );
    if (!r) return MHD_NO;

    MHD_add_response_header(r, "Content-Type", "application/json; charset=utf-8");
    MHD_add_response_header(r, "Access-Control-Allow-Origin", "*");
    MHD_add_response_header(r, "Access-Control-Allow-Headers", "Content-Type, Authorization");
    MHD_add_response_header(r, "Access-Control-Allow-Methods", "GET, POST, OPTIONS");

    int ret = MHD_queue_response(c, status, r);
    MHD_destroy_response(r);
    return ret;
}

static struct json_object *make_response(int ok, const char *message) {
    struct json_object *o = json_object_new_object();
    json_object_object_add(o, "success", json_object_new_boolean(ok));
    json_object_object_add(o, "message", json_object_new_string(message));
    return o;
}

static const char *strval(struct json_object *o, const char *key) {
    struct json_object *v = NULL;
    if (!o || !json_object_object_get_ex(o, key, &v) || !json_object_is_type(v, json_type_string)) {
        return "";
    }
    return json_object_get_string(v);
}

static double numval(struct json_object *o, const char *key) {
    struct json_object *v = NULL;
    if (!o || !json_object_object_get_ex(o, key, &v)) return 0.0;
    if (json_object_is_type(v, json_type_int) || json_object_is_type(v, json_type_double)) {
        return json_object_get_double(v);
    }
    return 0.0;
}

static void add_balance(struct json_object *o, double b) {
    json_object_object_add(o, "balance", json_object_new_double(b));
}

static MYSQL_STMT *prepare_stmt(const char *sql) {
    if (!db || !sql) return NULL;
    MYSQL_STMT *s = mysql_stmt_init(db);
    if (!s) return NULL;
    if (mysql_stmt_prepare(s, sql, (unsigned long)strlen(sql)) != 0) {
        fprintf(stderr, "Prepared statement error: %s\n", mysql_error(db));
        mysql_stmt_close(s);
        return NULL;
    }
    return s;
}

static int get_balance(int id, double *balance) {
    if (id <= 0 || !balance) return 0;
    MYSQL_STMT *s = prepare_stmt("SELECT balance FROM accounts WHERE id=? AND active=1");
    if (!s) return 0;

    MYSQL_BIND p[1] = {0};
    p[0].buffer_type = MYSQL_TYPE_LONG;
    p[0].buffer = &id;

    if (mysql_stmt_bind_param(s, p) != 0 || mysql_stmt_execute(s) != 0) {
        mysql_stmt_close(s);
        return 0;
    }

    double b = 0.0;
    MYSQL_BIND r[1] = {0};
    r[0].buffer_type = MYSQL_TYPE_DOUBLE;
    r[0].buffer = &b;

    if (mysql_stmt_bind_result(s, r) != 0 || mysql_stmt_fetch(s) != 0) {
        mysql_stmt_close(s);
        return 0;
    }

    mysql_stmt_close(s);
    *balance = b;
    return 1;
}

static int find_account(const char *account_no, int *id) {
    if (!account_no || !*account_no || !id) return 0;
    MYSQL_STMT *s = prepare_stmt("SELECT id FROM accounts WHERE account_number=? AND active=1");
    if (!s) return 0;

    unsigned long len = (unsigned long)strlen(account_no);
    MYSQL_BIND p[1] = {0};
    p[0].buffer_type = MYSQL_TYPE_STRING;
    p[0].buffer = (void *)account_no;
    p[0].buffer_length = len;
    p[0].length = &len;

    if (mysql_stmt_bind_param(s, p) != 0 || mysql_stmt_execute(s) != 0) {
        mysql_stmt_close(s);
        return 0;
    }

    int value = 0;
    MYSQL_BIND r[1] = {0};
    r[0].buffer_type = MYSQL_TYPE_LONG;
    r[0].buffer = &value;

    if (mysql_stmt_bind_result(s, r) != 0 || mysql_stmt_fetch(s) != 0) {
        mysql_stmt_close(s);
        return 0;
    }

    mysql_stmt_close(s);
    *id = value;
    return 1;
}

static int log_tx(int id, const char *type, double amount, const char *note) {
    if (id <= 0 || !type || !note || amount <= 0.0) return 0;
    MYSQL_STMT *s = prepare_stmt(
        "INSERT INTO transactions(account_id, type, amount, note) VALUES(?, ?, ?, ?)"
    );
    if (!s) return 0;

    unsigned long tl = (unsigned long)strlen(type);
    unsigned long nl = (unsigned long)strlen(note);

    MYSQL_BIND p[4] = {0};
    p[0].buffer_type = MYSQL_TYPE_LONG;   p[0].buffer = &id;
    p[1].buffer_type = MYSQL_TYPE_STRING; p[1].buffer = (void *)type; p[1].buffer_length = tl; p[1].length = &tl;
    p[2].buffer_type = MYSQL_TYPE_DOUBLE; p[2].buffer = &amount;
    p[3].buffer_type = MYSQL_TYPE_STRING; p[3].buffer = (void *)note; p[3].buffer_length = nl; p[3].length = &nl;

    int ok = (mysql_stmt_bind_param(s, p) == 0 && mysql_stmt_execute(s) == 0) ? 1 : 0;
    mysql_stmt_close(s);
    return ok;
}

static int update_amount(int id, double amount, int deposit) {
    if (id <= 0 || amount <= 0.0) return 0;

    const char *sql = deposit
        ? "UPDATE accounts SET balance = balance + ? WHERE id=? AND active=1"
        : "UPDATE accounts SET balance = balance - ? WHERE id=? AND active=1 AND balance >= ?";

    MYSQL_STMT *s = prepare_stmt(sql);
    if (!s) return 0;

    MYSQL_BIND p[3] = {0};
    p[0].buffer_type = MYSQL_TYPE_DOUBLE; p[0].buffer = &amount;
    p[1].buffer_type = MYSQL_TYPE_LONG;   p[1].buffer = &id;
    if (!deposit) {
        p[2].buffer_type = MYSQL_TYPE_DOUBLE; p[2].buffer = &amount;
    }

    int ok = (mysql_stmt_bind_param(s, p) == 0 &&
              mysql_stmt_execute(s) == 0 &&
              mysql_stmt_affected_rows(s) == 1) ? 1 : 0;
    mysql_stmt_close(s);
    return ok;
}

static int login_route(const char *account, const char *pin, struct json_object **out) {
    if (!account || !pin || !*account || !*pin || strlen(account) > 30 || strlen(pin) > 12) {
        *out = make_response(0, "Enter a valid account number and PIN");
        return 1;
    }

    MYSQL_STMT *s = prepare_stmt(
        "SELECT id, name, pin_hash, pin_salt, failed_attempts, "
        "(locked_until IS NOT NULL AND locked_until > NOW()) "
        "FROM accounts WHERE account_number=? AND active=1"
    );
    if (!s) {
        *out = make_response(0, "Database error");
        return 1;
    }

    unsigned long acc_len = (unsigned long)strlen(account);
    MYSQL_BIND p[1] = {0};
    p[0].buffer_type = MYSQL_TYPE_STRING;
    p[0].buffer = (void *)account;
    p[0].buffer_length = acc_len;
    p[0].length = &acc_len;

    if (mysql_stmt_bind_param(s, p) != 0 || mysql_stmt_execute(s) != 0) {
        mysql_stmt_close(s);
        *out = make_response(0, "Database error");
        return 1;
    }

    int id = 0, failed = 0, locked = 0;
    char name[101] = {0}, hash[65] = {0}, salt[33] = {0};
    unsigned long name_len = 0, hash_len = 0, salt_len = 0;

    MYSQL_BIND r[6] = {0};
    r[0].buffer_type = MYSQL_TYPE_LONG;   r[0].buffer = &id;
    r[1].buffer_type = MYSQL_TYPE_STRING; r[1].buffer = name; r[1].buffer_length = 100; r[1].length = &name_len;
    r[2].buffer_type = MYSQL_TYPE_STRING; r[2].buffer = hash; r[2].buffer_length = 64;  r[2].length = &hash_len;
    r[3].buffer_type = MYSQL_TYPE_STRING; r[3].buffer = salt; r[3].buffer_length = 32;  r[3].length = &salt_len;
    r[4].buffer_type = MYSQL_TYPE_LONG;   r[4].buffer = &failed;
    r[5].buffer_type = MYSQL_TYPE_LONG;   r[5].buffer = &locked;

    if (mysql_stmt_bind_result(s, r) != 0 || mysql_stmt_fetch(s) != 0) {
        mysql_stmt_close(s);
        *out = make_response(0, "Invalid account number or PIN");
        return 1;
    }
    mysql_stmt_close(s);

    name[name_len < 100 ? name_len : 100] = '\0';
    hash[hash_len < 64 ? hash_len : 64] = '\0';
    salt[salt_len < 32 ? salt_len : 32] = '\0';

    if (locked) {
        *out = make_response(0, "Account temporarily locked. Try again after 15 minutes.");
        return 1;
    }

    if (!verify_pin(pin, salt, hash)) {
        MYSQL_STMT *u = prepare_stmt(
            "UPDATE accounts SET failed_attempts = failed_attempts + 1, "
            "locked_until = IF(failed_attempts + 1 >= 3, DATE_ADD(NOW(), INTERVAL 15 MINUTE), locked_until) "
            "WHERE id=?"
        );
        if (u) {
            MYSQL_BIND b[1] = {0};
            b[0].buffer_type = MYSQL_TYPE_LONG;
            b[0].buffer = &id;
            mysql_stmt_bind_param(u, b);
            mysql_stmt_execute(u);
            mysql_stmt_close(u);
        }
        *out = make_response(
            0,
            (failed + 1 >= 3)
                ? "3 failed attempts. Account locked for 15 minutes."
                : "Invalid account number or PIN"
        );
        return 1;
    }

    MYSQL_STMT *u = prepare_stmt("UPDATE accounts SET failed_attempts=0, locked_until=NULL WHERE id=?");
    if (u) {
        MYSQL_BIND b[1] = {0};
        b[0].buffer_type = MYSQL_TYPE_LONG;
        b[0].buffer = &id;
        mysql_stmt_bind_param(u, b);
        mysql_stmt_execute(u);
        mysql_stmt_close(u);
    }

    char token[TOKEN_HEX_LEN + 1] = {0};
    if (!create_session(id, token)) {
        *out = make_response(0, "Could not create session");
        return 1;
    }

    double balance = 0.0;
    if (!get_balance(id, &balance)) {
        OPENSSL_cleanse(token, sizeof(token));
        *out = make_response(0, "Could not load account");
        return 1;
    }

    *out = make_response(1, "Login successful");
    json_object_object_add(*out, "token", json_object_new_string(token));
    json_object_object_add(*out, "name", json_object_new_string(name));
    add_balance(*out, balance);
    OPENSSL_cleanse(token, sizeof(token));
    return 1;
}

static int route(struct MHD_Connection *c, const char *url, const char *method, const char *body) {
    struct json_object *in = json_tokener_parse((body && *body) ? body : "{}");
    if (!in) in = json_object_new_object();

    struct json_object *out = NULL;
    int status = MHD_HTTP_OK;

    if (strcmp(url, "/api/login") == 0 && strcmp(method, "POST") == 0) {
        login_route(strval(in, "accountNumber"), strval(in, "pin"), &out);
    } else {
        int auth_id = 0;
        if (!authenticate_request(c, &auth_id)) {
            out = make_response(0, "Unauthorized: valid session token required");
            status = MHD_HTTP_UNAUTHORIZED;
        } else if (strcmp(url, "/api/balance") == 0 && strcmp(method, "GET") == 0) {
            double b = 0.0;
            int ok = get_balance(auth_id, &b);
            out = make_response(ok, ok ? "Balance loaded" : "Account not found");
            if (ok) add_balance(out, b);
        } else if ((strcmp(url, "/api/deposit") == 0 || strcmp(url, "/api/withdraw") == 0) &&
                   strcmp(method, "POST") == 0) {
            double a = numval(in, "amount");
            int deposit = (strcmp(url, "/api/deposit") == 0) ? 1 : 0;

            if (a <= 0.0 || a > 1000000000.0) {
                out = make_response(0, "Enter a valid amount");
            } else if (update_amount(auth_id, a, deposit)) {
                log_tx(auth_id, deposit ? "DEPOSIT" : "WITHDRAW", a,
                       deposit ? "Cash deposit" : "Cash withdrawal");
                out = make_response(1, deposit ? "Deposit successful" : "Please collect your cash");
                double b = 0.0;
                if (get_balance(auth_id, &b)) add_balance(out, b);
            } else {
                out = make_response(0, deposit ? "Deposit failed" : "Insufficient balance or withdrawal failed");
            }
        } else if (strcmp(url, "/api/transfer") == 0 && strcmp(method, "POST") == 0) {
            int rid = 0;
            const char *to = strval(in, "receiverAccount");
            double a = numval(in, "amount");
            double b = 0.0;

            if (a <= 0.0 || a > 1000000000.0 || !find_account(to, &rid) || rid == auth_id) {
                out = make_response(0, "Check receiver account and amount");
            } else if (!get_balance(auth_id, &b) || b < a) {
                out = make_response(0, "Insufficient balance");
            } else {
                mysql_autocommit(db, 0);
                int ok = update_amount(auth_id, a, 0) &&
                         update_amount(rid, a, 1) &&
                         log_tx(auth_id, "TRANSFER_OUT", a, to) &&
                         log_tx(rid, "TRANSFER_IN", a, "Received transfer");
                if (ok && mysql_commit(db) == 0) {
                    out = make_response(1, "Transfer successful");
                    if (get_balance(auth_id, &b)) add_balance(out, b);
                } else {
                    mysql_rollback(db);
                    out = make_response(0, "Transfer failed");
                }
                mysql_autocommit(db, 1);
            }
        } else if (strcmp(url, "/api/history") == 0 && strcmp(method, "GET") == 0) {
            out = make_response(1, "Transaction history");
            struct json_object *arr = json_object_new_array();

            MYSQL_STMT *s = prepare_stmt(
                "SELECT type, amount, note, created_at FROM transactions WHERE account_id=? ORDER BY id DESC LIMIT 20"
            );
            if (s) {
                MYSQL_BIND p[1] = {0};
                p[0].buffer_type = MYSQL_TYPE_LONG;
                p[0].buffer = &auth_id;

                if (mysql_stmt_bind_param(s, p) == 0 && mysql_stmt_execute(s) == 0) {
                    char type[31] = {0}, note[256] = {0}, date[32] = {0};
                    double amount = 0.0;
                    unsigned long tl = 0, nl = 0, dl = 0;

                    MYSQL_BIND r[4] = {0};
                    r[0].buffer_type = MYSQL_TYPE_STRING; r[0].buffer = type; r[0].buffer_length = 30;  r[0].length = &tl;
                    r[1].buffer_type = MYSQL_TYPE_DOUBLE; r[1].buffer = &amount;
                    r[2].buffer_type = MYSQL_TYPE_STRING; r[2].buffer = note; r[2].buffer_length = 255; r[2].length = &nl;
                    r[3].buffer_type = MYSQL_TYPE_STRING; r[3].buffer = date; r[3].buffer_length = 31;  r[3].length = &dl;

                    if (mysql_stmt_bind_result(s, r) == 0) {
                        while (mysql_stmt_fetch(s) == 0) {
                            type[tl < 30 ? tl : 30] = '\0';
                            note[nl < 255 ? nl : 255] = '\0';
                            date[dl < 31 ? dl : 31] = '\0';

                            struct json_object *it = json_object_new_object();
                            json_object_object_add(it, "type", json_object_new_string(type));
                            json_object_object_add(it, "amount", json_object_new_double(amount));
                            json_object_object_add(it, "note", json_object_new_string(note));
                            json_object_object_add(it, "date", json_object_new_string(date));
                            json_object_array_add(arr, it);
                        }
                    }
                }
                mysql_stmt_close(s);
            }
            json_object_object_add(out, "transactions", arr);
        } else {
            out = make_response(0, "Endpoint not found");
            status = MHD_HTTP_NOT_FOUND;
        }
    }

    int ret = send_json(c, status, out);
    json_object_put(out);
    json_object_put(in);
    return ret;
}

static enum MHD_Result handler(void *cls, struct MHD_Connection *c,
                               const char *url, const char *method, const char *ver,
                               const char *upload_data, size_t *upload_data_size,
                               void **con_cls) {
    (void)cls;
    (void)ver;

    if (strcmp(method, "OPTIONS") == 0) {
        struct MHD_Response *r = MHD_create_response_from_buffer(0, "", MHD_RESPMEM_PERSISTENT);
        if (!r) return MHD_NO;
        MHD_add_response_header(r, "Access-Control-Allow-Origin", "*");
        MHD_add_response_header(r, "Access-Control-Allow-Headers", "Content-Type, Authorization");
        MHD_add_response_header(r, "Access-Control-Allow-Methods", "GET, POST, OPTIONS");
        int x = MHD_queue_response(c, MHD_HTTP_NO_CONTENT, r);
        MHD_destroy_response(r);
        return x;
    }

    if (!*con_cls) {
        Buffer *b = calloc(1, sizeof(Buffer));
        if (!b) return MHD_NO;
        *con_cls = b;
        return MHD_YES;
    }

    Buffer *b = *con_cls;
    if (*upload_data_size > 0) {
        if (!buffer_append(b, upload_data, *upload_data_size)) {
            *upload_data_size = 0;
            return MHD_NO;
        }
        *upload_data_size = 0;
        return MHD_YES;
    }

    int ret = route(c, url, method, b->data ? b->data : "");
    buffer_free(b);
    free(b);
    *con_cls = NULL;
    return ret;