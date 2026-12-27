#include "llama.h"
#include <cmath>
#include <fcntl.h>
#include <glob.h>
#include <sys/syscall.h>
#include <cstdio>
#include <cstring>
#include <sys/klog.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

static_assert(sizeof(llama_token) == 4);

static void check(bool ok) {
    if (!ok) _exit(2);
}

static void receive(int fd, void *out, size_t len) {
    auto p = static_cast<char *>(out);
    while (len) {
        auto n = read(fd, p, len);
        check(n > 0);
        len -= n;
        p += n;
    }
}

static char byte() {
    char b;
    receive(0, &b, 1);
    return b;
}

static void send(const char *s) {
    check(write(1, s, strlen(s)) == (ssize_t) strlen(s));
}

struct Fact {
    char text[96];
    llama_token tokens[16];
};

static void worker(Fact *hold) {
    int port = -1;
    for (int i = 0; i < 500 && port < 0; ++i) {
        port = open("/dev/vport0p1", O_RDWR);
        if (port < 0) usleep(10000);
    }
    check(port >= 0);
    llama_log_set([](ggml_log_level, const char *, void *) {}, nullptr);
    llama_backend_init();
    auto mp = llama_model_default_params();
    mp.n_gpu_layers = 0;
    auto model = llama_model_load_from_file("/model", mp);
    check(model);
    auto vocab = llama_model_get_vocab(model);
    auto cp = llama_context_default_params();
    cp.n_ctx = 256;
    cp.n_threads = cp.n_threads_batch = 1;
    auto ctx = llama_init_from_model(model, cp);
    check(ctx);
    auto mem = llama_get_memory(ctx);
    llama_token alphabet[257];
    auto file = fopen("/alphabet", "rb");
    check(file && fread(alphabet, sizeof(llama_token), 256, file) == 256);
    fclose(file);
    alphabet[256] = llama_vocab_eos(vocab);
    for (auto id : alphabet) check(id >= 0 && id < llama_vocab_n_tokens(vocab));

    auto decode = [&](llama_token *ids, int count) {
        check(llama_decode(ctx, llama_batch_get_one(ids, count)) == 0);
    };
    auto literal = [&](const char *s) {
        llama_token tokens[32];
        int n = llama_tokenize(vocab, s, strlen(s), tokens, 32, false, false);
        check(n > 0);
        decode(tokens, n);
        return n;
    };
    auto query = [&]() {
        literal("Archive code:");
        llama_token answer[16];
        for (int i = 0; i < 16; ++i) {
            auto scores = llama_get_logits_ith(ctx, -1);
            check(scores);
            llama_token best = alphabet[0];
            for (auto id : alphabet) {
                check(std::isfinite(scores[id]));
                if (scores[id] > scores[best]) best = id;
            }
            if (best == alphabet[256]) {
                send("EOS\n");
                return;
            }
            answer[i] = best;
            if (i < 15) decode(&answer[i], 1);
        }
        send("IDS\n");
        check(write(port, answer, sizeof(answer)) == sizeof(answer));
    };

    send("READY\n");
    char mode = byte();
    check(mode == 'A' || mode == 'B' || mode == 'R' || mode == 'S');
    if (mode == 'B') {
        query();
        llama_memory_clear(mem, true);
        send("NEXT\n");
    }
    Fact fact;
    receive(port, fact.text, sizeof(fact.text));
    check(llama_tokenize(vocab, fact.text, sizeof(fact.text), fact.tokens, 16, false, false) == 16);
    int prefix = 0;
    for (int i = 0; i < 3; ++i) {
        prefix += literal("Archive code:");
        decode(fact.tokens, 16);
        prefix += 16 + literal("\n");
    }
    query();
    if (mode == 'A') {
        check(llama_memory_seq_rm(mem, 0, prefix, -1));
        query();
    }
    if (mode == 'R') memcpy(hold, &fact, sizeof(fact));
    send("LIVE\n");
    check(byte() == 'W');
    check(close(port) == 0);
    explicit_bzero(&fact, sizeof(fact));
    llama_memory_clear(mem, true);
    llama_free(ctx);
    llama_model_free(model);
    llama_backend_free();
    _exit(0);
}

int main() {
    check(getpid() == 1 && mount("proc", "/proc", "proc", 0, nullptr) == 0);
    check(mount("sysfs", "/sys", "sysfs", 0, nullptr) == 0);
    check(mount("devtmpfs", "/dev", "devtmpfs", 0, nullptr) == 0);
    int module = open("/virtio_mmio.ko", O_RDONLY);
    check(module >= 0 && syscall(SYS_finit_module, module, "", 0) == 0);
    close(module);
    termios tty{};
    check(tcgetattr(0, &tty) == 0);
    cfmakeraw(&tty);
    check(tcsetattr(0, TCSANOW, &tty) == 0);
    static char boot[65536];
    check(klogctl(3, boot, sizeof(boot)-1) > 0 && strstr(boot, "heap free:on"));
    auto hold = static_cast<Fact *>(mmap(nullptr, 4096, PROT_READ | PROT_WRITE,
                                          MAP_SHARED | MAP_ANONYMOUS, -1, 0));
    check(hold != MAP_FAILED);
    pid_t child = fork();
    check(child >= 0);
    if (!child) worker(hold);
    int status;
    check(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    send("REAPED\n");
    check(byte() == 'U');
    glob_t devices{};
    check(glob("/sys/bus/virtio/drivers/virtio_console/virtio*", 0, nullptr, &devices) == 0);
    check(devices.gl_pathc == 1);
    auto name = strrchr(devices.gl_pathv[0], '/') + 1;
    int driver = open("/sys/bus/virtio/drivers/virtio_console/unbind", O_WRONLY);
    check(driver >= 0 && write(driver, name, strlen(name)) == (ssize_t) strlen(name));
    close(driver);
    check(access(devices.gl_pathv[0], F_OK) != 0);
    globfree(&devices);
    send("UNBOUND\n");
    check(byte() == 'X');
    explicit_bzero(hold, sizeof(Fact));
    send("EXIT\n");
    reboot(RB_POWER_OFF);
    return 1;
}
