#include <arpa/inet.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#define CHECK(x) do { if (!(x)) { ERR_print_errors_fp(stderr); fprintf(stderr,"failure line %d\n",__LINE__); exit(2); } } while (0)
static int updates = 0;
static void observe(int writing, int version, int kind, const void *data,
                    size_t len, SSL *ssl, void *arg) {
    (void)version; (void)ssl; (void)arg;
    if (!writing && kind == SSL3_RT_HANDSHAKE && len >= 1
        && ((const unsigned char *)data)[0] == SSL3_MT_KEY_UPDATE) {
        CHECK(len == 5 && ((const unsigned char *)data)[4] == 0);
        updates++;
    }
}
int main(int argc, char **argv) {
    CHECK(argc == 4);
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    CHECK(ctx);
    SSL_CTX_set_msg_callback(ctx, observe);
    CHECK(SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION));
    CHECK(SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION));
    CHECK(SSL_CTX_set1_groups_list(ctx, "X25519"));
    CHECK(SSL_CTX_set_num_tickets(ctx, 0));
    CHECK(SSL_CTX_use_certificate_chain_file(ctx, argv[1]));
    CHECK(SSL_CTX_use_PrivateKey_file(ctx, argv[2], SSL_FILETYPE_PEM));
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(fd >= 0);
    struct sockaddr_in addr = { .sin_family=AF_INET, .sin_addr.s_addr=htonl(INADDR_LOOPBACK), .sin_port=0 };
    CHECK(bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    CHECK(listen(fd, 1) == 0);
    socklen_t alen=sizeof(addr);
    CHECK(getsockname(fd, (struct sockaddr *)&addr, &alen) == 0);
    printf("%u\n",ntohs(addr.sin_port)); fflush(stdout);
    int conn=accept(fd,NULL,NULL);
    CHECK(conn >= 0);
    struct timeval limit = { .tv_sec = 15, .tv_usec = 0 };
    CHECK(setsockopt(conn, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof(limit)) == 0);
    CHECK(setsockopt(conn, SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof(limit)) == 0);
    SSL *ssl=SSL_new(ctx);
    CHECK(ssl && SSL_set_fd(ssl,conn));
    CHECK(SSL_accept(ssl)==1);
    char req[4096]={0};
    CHECK(SSL_read(ssl,req,sizeof(req)-1)>0);
    CHECK(strncmp(req,"GET /probe HTTP/1.1\r\n",21)==0);
    int mode = atoi(argv[3]);
    int count = mode == 3 ? 2 : mode != 0;
    for (int i = 0; i < count; i++) {
        CHECK(SSL_key_update(ssl, mode >= 2 ? SSL_KEY_UPDATE_REQUESTED
                                         : SSL_KEY_UPDATE_NOT_REQUESTED) == 1);
        CHECK(SSL_do_handshake(ssl) == 1);
        if (mode == 3 && i == 0) {
            const char *headers="HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\n";
            CHECK(SSL_write(ssl, headers, strlen(headers)) == (int)strlen(headers));
        }
    }
    const char *response="HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nUPDATE-OK";
    if (mode == 3) {
        response="UPDATE-OK";
    }
    CHECK(SSL_write(ssl,response,strlen(response))==(int)strlen(response));
    puts("sent HTTP 200 UPDATE-OK"); fflush(stdout);
    SSL_shutdown(ssl);
    CHECK(SSL_read(ssl, req, sizeof(req)) <= 0);
    CHECK(updates == (mode >= 2 ? count : 0));
    printf("updates_sent=%d updates_received=%d\n", count, updates);
    fflush(stdout);
    SSL_free(ssl); SSL_CTX_free(ctx); close(conn); close(fd);
    return 0;
}
