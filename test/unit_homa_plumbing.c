// SPDX-License-Identifier: BSD-2-Clause OR GPL-2.0+

#include "homa_impl.h"
#include "homa_offload.h"
#include "homa_peer.h"
#include "homa_pool.h"
#define KSELFTEST_NOT_MAIN 1
#include "kselftest_harness.h"
#include "ccutils.h"
#include "mock.h"
#include "utils.h"

extern struct ctl_table homa_ctl_table[];

FIXTURE(homa_plumbing) {
	struct in6_addr client_ip[1];
	int client_port;
	struct in6_addr server_ip[1];
	int server_port;
	u64 client_id;
	u64 server_id;
	struct homa homa;
	struct homa_net *hnet;
	struct homa_sock hsk;
	union sockaddr_in_union client_addr;
	union sockaddr_in_union server_addr;
	struct homa_data_hdr data;
	int starting_skb_count;
	struct msghdr recvmsg_hdr;
	struct homa_recvmsg_args recvmsg_args;
	struct iovec send_vec[2];
	struct msghdr sendmsg_hdr;
	struct homa_sendmsg_args sendmsg_args;
	char buffer[2000];
	sockptr_t optval;
	union sockaddr_in_union addr;
};
FIXTURE_SETUP(homa_plumbing)
{
	self->client_ip[0] = unit_get_in_addr("196.168.0.1");
	self->client_port = 40000;
	self->server_ip[0] = unit_get_in_addr("1.2.3.4");
	self->server_port = 99;
	self->client_id = 1234;
	self->server_id = 1235;
	self->client_addr.in6.sin6_addr = self->client_ip[0];
	self->client_addr.in6.sin6_port = htons(self->client_port);
	self->server_addr.in6.sin6_addr = self->server_ip[0];
	self->server_addr.in6.sin6_port = htons(self->server_port);
	homa_init(&self->homa);
	if (self->homa.wmem_max == 0)
		printf("homa_plumbing fixture found wmem_max 0\n");
	self->hnet = mock_hnet(0, &self->homa);
	mock_sock_init(&self->hsk, self->hnet, 0);
	self->client_addr.in6.sin6_family = self->hsk.inet.sk.sk_family;
	self->server_addr.in6.sin6_family = self->hsk.inet.sk.sk_family;
	if (self->hsk.inet.sk.sk_family == AF_INET) {
		self->client_addr.in4.sin_addr.s_addr =
			ipv6_to_ipv4(self->client_addr.in6.sin6_addr);
		self->server_addr.in4.sin_addr.s_addr =
			ipv6_to_ipv4(self->server_addr.in6.sin6_addr);
	}
	homa_sock_bind(self->hnet, &self->hsk, self->server_port);
	memset(&self->data, 0, sizeof(self->data));
	self->data = (struct homa_data_hdr){.common = {
		.sport = htons(self->client_port),
		.dport = htons(self->server_port),
		.type = DATA,
		.sender_id = cpu_to_be64(self->client_id)},
		.msg_length = htonl(10000),
#ifndef __STRIP__ /* See strip.py */
		.incoming = htonl(10000),
#endif /* See strip.py */
	};
	memset(&self->recvmsg_args, 0, sizeof(self->recvmsg_args));
	self->recvmsg_hdr.msg_name = &self->addr;
	self->recvmsg_hdr.msg_namelen = 0;
	self->recvmsg_hdr.msg_control = &self->recvmsg_args;
	self->recvmsg_hdr.msg_controllen = sizeof(self->recvmsg_args);
	self->recvmsg_hdr.msg_flags = MSG_DONTWAIT;
	memset(&self->recvmsg_args, 0, sizeof(self->recvmsg_args));
	self->send_vec[0].iov_base = self->buffer;
	self->send_vec[0].iov_len = 100;
	self->send_vec[1].iov_base = self->buffer + 1000;
	self->send_vec[1].iov_len = 100;
	self->sendmsg_hdr.msg_name = &self->client_addr;
	self->sendmsg_hdr.msg_namelen = sizeof(self->client_addr);
	iov_iter_init(&self->sendmsg_hdr.msg_iter, WRITE, self->send_vec,
			2, 200);
	self->sendmsg_hdr.msg_control = &self->sendmsg_args;
	self->sendmsg_hdr.msg_controllen = sizeof(self->sendmsg_args);
	self->sendmsg_hdr.msg_control_is_user = 0;
	memset(&self->sendmsg_args, 0, sizeof(self->sendmsg_args));
	self->optval.user = (void *) 0x100000;
	self->optval.is_kernel = 0;
	unit_log_clear();
	if (self->homa.wmem_max == 0)
		printf("homa_plumbing fixture set wmem_max 0\n");
}
FIXTURE_TEARDOWN(homa_plumbing)
{
	if (self->recvmsg_args.num_bpages > 0)
		homa_pool_free_bufs(self->hsk.buffer_pool,
				self->recvmsg_args.num_bpages,
				self->recvmsg_args.bpage_offsets);
	homa_destroy(&self->homa);
	unit_teardown();
}

/* The following hook function frees hook_rpc. */
static struct homa_rpc *hook_rpc;
static void unlock_hook(char *id)
{
	if (strcmp(id, "unlock") != 0)
		return;
	if (hook_rpc) {
		homa_rpc_end(hook_rpc);
		hook_rpc = 0;
	}
}

/* The following hook function creates new server RPCs. */
struct _test_data_homa_plumbing *saved_self;
static void create_rpcs_hook(char *id)
{
	if (strcmp(id, "kmalloc") != 0 || !saved_self)
		return;
	unit_server_rpc(&saved_self->hsk, UNIT_IN_SERVICE,
			saved_self->client_ip, saved_self->server_ip,
			saved_self->client_port, saved_self->server_id + 2,
			5000, 2000);
	unit_server_rpc(&saved_self->hsk, UNIT_IN_SERVICE,
			saved_self->client_ip, saved_self->server_ip,
			saved_self->client_port, saved_self->server_id + 4,
			5000, 2000);
	saved_self = NULL;
}

#ifndef __UPSTREAM__ /* See strip.py */
TEST_F(homa_plumbing, homa_load__error_in_tt_init)
{
	int result;

	homa_destroy(&self->homa);

	/* Fail the first timetrace-buffer allocation. homa_load must
	 * propagate tt_init's error instead of continuing initialization.
	 */
	mock_kmalloc_errors = 1;
	result = homa_load();
	EXPECT_EQ(-1, result);
}
#endif /* See strip.py */
TEST_F(homa_plumbing, homa_load__error_in_inet6_register_protosw)
{
	homa_destroy(&self->homa);

	mock_register_protosw_errors = 1;
	EXPECT_EQ(EINVAL, -homa_load());
}

TEST_F(homa_plumbing, homa_load__destroy_after_unregister)
{
	const char *events[] = {
		"inet_del_protocol",
		"inet6_del_protocol",
		"inet_unregister_protosw",
		"inet6_unregister_protosw",
		"proto_unregister HOMA",
		"proto_unregister HOMAv6",
		"unregister_pernet_subsys"
	};
	const char *log;
	const char *destroy;
	int result;

	homa_destroy(&self->homa);

	/* Exclude destruction of the fixture's Homa instance. */
	unit_log_clear();

	/* Fail after all registrations have succeeded, so loading must
	 * unwind them before destroying the shared Homa state.
	 */
	mock_kthread_create_errors = 1;
	result = homa_load();
	EXPECT_EQ(-EACCES, result);

	log = unit_log_get();
	EXPECT_SUBSTR("homa_destroy", log);
	destroy = strstr(log, "homa_destroy");

	/* Require each unregistration to precede destruction, without
	 * constraining the order of the unregistrations themselves.
	 */
	for (int i = 0; i < ARRAY_SIZE(events); i++) {
		const char *event = strstr(log, events[i]);

		EXPECT_NE(NULL, event);
		EXPECT_SUBSTR(events[i], log);
		if (event && destroy && event > destroy)
			FAIL("Expected '%s' to precede 'homa_destroy' in '%s'",
			     events[i], log);
	}

	/* The global Homa instance must be destroyed exactly once. */
	if (destroy)
		EXPECT_NOSUBSTR("homa_destroy",
				destroy + strlen("homa_destroy"));
}

TEST_F(homa_plumbing, homa_net_exit__free_route)
{
	struct in6_addr addr1 = unit_get_in_addr("1.2.3.4");
	struct in6_addr addr2 = unit_get_in_addr("1.2.3.5");
	struct in6_addr addr3 = unit_get_in_addr("1.2.3.6");

	homa_route_release(homa_route_get(&self->hsk, &addr1));
	homa_route_release(homa_route_get(&self->hsk, &addr2));
	homa_route_release(homa_route_get(&self->hsk, &addr3));

	EXPECT_EQ(3, unit_count_routes(&self->homa));
	homa_net_exit(mock_net_for_hnet(self->hsk.hnet));
	EXPECT_EQ(0, unit_count_routes(&self->homa));
}

TEST_F(homa_plumbing, homa_bind__version_mismatch)
{
	struct SOCKADDR addr = {};
	struct socket sock = {};
	int result;

	// Make sure the test uses IPv4.
	mock_ipv6 = false;
	unit_sock_destroy(&self->hsk);
	mock_sock_init(&self->hsk, self->hnet, 0);
	addr.sa_family = AF_INET6;
	sock.sk = &self->hsk.inet.sk;
	result = homa_bind(&sock, (struct SOCKADDR *)&addr, sizeof(addr));
	EXPECT_EQ(EAFNOSUPPORT, -result);
	EXPECT_STREQ("address family in bind address didn't match socket",
		     self->hsk.error_msg);
}
TEST_F(homa_plumbing, homa_bind__ipv6_address_too_short)
{
	union sockaddr_in_union addr = {};
	struct socket sock = {};
	int result;

	// Make sure the test uses IPv6.
	mock_ipv6 = true;
	unit_sock_destroy(&self->hsk);
	mock_sock_init(&self->hsk, self->hnet, 0);

	addr.in6.sin6_family = AF_INET6;
	sock.sk = &self->hsk.inet.sk;
	result = homa_bind(&sock, (struct SOCKADDR *)&addr.sa, sizeof(addr.in6)-1);
	EXPECT_EQ(EINVAL, -result);
	EXPECT_STREQ("ipv6 address too short", self->hsk.error_msg);
}
TEST_F(homa_plumbing, homa_bind__ipv6_ok)
{
	union sockaddr_in_union addr = {};
	struct socket sock = {};
	int result;

	// Make sure the test uses IPv6.
	mock_ipv6 = true;
	unit_sock_destroy(&self->hsk);
	mock_sock_init(&self->hsk, self->hnet, 0);
	self->hsk.is_server = false;

	addr.in6.sin6_family = AF_INET6;
	addr.in6.sin6_port = htons(123);
	sock.sk = &self->hsk.inet.sk;
	result = homa_bind(&sock, (struct SOCKADDR *)&addr.sa, sizeof(addr.in6));
	EXPECT_EQ(0, -result);
	EXPECT_EQ(123, self->hsk.port);
	EXPECT_EQ(1, self->hsk.is_server);
}
TEST_F(homa_plumbing, homa_bind__ipv4_address_too_short)
{
	union sockaddr_in_union addr = {};
	struct socket sock = {};
	int result;

	// Make sure the test uses IPv4.
	mock_ipv6 = false;
	unit_sock_destroy(&self->hsk);
	mock_sock_init(&self->hsk, self->hnet, 0);

	addr.in4.sin_family = AF_INET;
	sock.sk = &self->hsk.inet.sk;
	result = homa_bind(&sock, (struct SOCKADDR *)&addr.sa, sizeof(addr.in4)-1);
	EXPECT_EQ(EINVAL, -result);
	EXPECT_STREQ("ipv4 address too short", self->hsk.error_msg);
}
TEST_F(homa_plumbing, homa_bind__ipv4_ok)
{
	union sockaddr_in_union addr = {};
	struct socket sock = {};
	int result;

	// Make sure the test uses IPv4.
	mock_ipv6 = false;
	unit_sock_destroy(&self->hsk);
	mock_sock_init(&self->hsk, self->hnet, 0);
	self->hsk.is_server = false;

	addr.in4.sin_family = AF_INET;
	addr.in4.sin_port = htons(345);
	sock.sk = &self->hsk.inet.sk;
	result = homa_bind(&sock, (struct SOCKADDR *)&addr.sa, sizeof(addr.in4));
	EXPECT_EQ(0, -result);
	EXPECT_EQ(345, self->hsk.port);
	EXPECT_EQ(1, self->hsk.is_server);
}

#ifndef __STRIP__ /* See strip.py */
TEST_F(homa_plumbing, homa_ioc_abort__basics)
{
	struct homa_rpc *crpc = unit_client_rpc(&self->hsk,
			UNIT_OUTGOING, self->client_ip, self->server_ip,
			self->server_port, self->client_id, 10000, 200);
	struct homa_abort_args args = {self->client_id, 0};

	ASSERT_NE(NULL, crpc);
	EXPECT_EQ(0, homa_ioc_abort(self->hsk.sock.sk_socket,
				    (unsigned long) &args));
	EXPECT_EQ(RPC_DEAD, crpc->state);
	EXPECT_EQ(0, unit_list_length(&self->hsk.active_rpcs));
}
TEST_F(homa_plumbing, homa_ioc_abort__cant_read_user_args)
{
	struct homa_abort_args args = {self->client_id, 0};

	mock_copy_data_errors = 1;
	EXPECT_EQ(EFAULT, -homa_ioc_abort(self->hsk.sock.sk_socket,
					  (unsigned long) &args));
	EXPECT_STREQ("invalid address for homa_abort_args",
		     self->hsk.error_msg);
}
TEST_F(homa_plumbing, homa_ioc_abort__nonzero_reserved_fields)
{
	struct homa_abort_args args;

	args._pad1 = 777;
	EXPECT_EQ(EINVAL, -homa_ioc_abort(self->hsk.sock.sk_socket,
					  (unsigned long) &args));
	EXPECT_STREQ("reserved fields in homa_abort_args must be zero",
		     self->hsk.error_msg);
}
TEST_F(homa_plumbing, homa_ioc_abort__abort_multiple_rpcs)
{
	struct homa_rpc *crpc1 = unit_client_rpc(&self->hsk,
			UNIT_OUTGOING, self->client_ip, self->server_ip,
			self->server_port, self->client_id, 10000, 200);
	struct homa_rpc *crpc2 = unit_client_rpc(&self->hsk,
			UNIT_OUTGOING, self->client_ip, self->server_ip,
			self->server_port, self->client_id, 10000, 200);
	struct homa_abort_args args = {0, ECANCELED};

	ASSERT_NE(NULL, crpc1);
	ASSERT_NE(NULL, crpc2);
	EXPECT_EQ(0, homa_ioc_abort(self->hsk.sock.sk_socket,
				    (unsigned long) &args));
	EXPECT_EQ(-ECANCELED, crpc1->error);
	EXPECT_EQ(-ECANCELED, crpc2->error);
	EXPECT_EQ(2, unit_list_length(&self->hsk.active_rpcs));
}
TEST_F(homa_plumbing, homa_ioc_abort__nonexistent_rpc)
{
	struct homa_abort_args args = {99, 0};

	EXPECT_EQ(EINVAL, -homa_ioc_abort(self->hsk.sock.sk_socket,
					  (unsigned long) &args));
	EXPECT_STREQ("RPC identifier did not match any existing RPC",
		     self->hsk.error_msg);
}
#endif /* See strip.py */

TEST_F(homa_plumbing, homa_ioc_info__cant_read_homa_info_from_user_space)
{
	struct homa_info hinfo;

	mock_copy_data_errors = 1;
	EXPECT_EQ(EFAULT, -homa_ioc_info(self->hsk.sock.sk_socket,
					 (unsigned long) &hinfo));
	EXPECT_STREQ("invalid address for homa_info", self->hsk.error_msg);
}
TEST_F(homa_plumbing, homa_ioc_info__basics)
{
	struct homa_info hinfo;

	memset(&hinfo, 0, sizeof(hinfo));
	EXPECT_EQ(0, -homa_ioc_info(self->hsk.sock.sk_socket,
				    (unsigned long) &hinfo));
	EXPECT_EQ(100 * HOMA_BPAGE_SIZE, hinfo.bpool_avail_bytes);
	EXPECT_EQ(99, hinfo.port);
}
TEST_F(homa_plumbing, homa_ioc_info__socket_shutdown)
{
	struct homa_info hinfo;
	struct homa_sock hsk;

	mock_sock_init(&hsk, self->hnet, self->server_port);
	homa_sock_shutdown(&hsk);

	EXPECT_EQ(ESHUTDOWN, -homa_ioc_info(self->hsk.sock.sk_socket,
					    (unsigned long) &hinfo));
	EXPECT_STREQ("socket has been shut down", hsk.error_msg);
	unit_sock_destroy(&hsk);
}
TEST_F(homa_plumbing, homa_ioc_info__rpc_info)
{
	struct homa_rpc_info info[10];
	struct homa_info hinfo;

	unit_server_rpc(&self->hsk, UNIT_IN_SERVICE, self->client_ip,
			self->server_ip, self->client_port, self->server_id,
			2000, 100);
	unit_server_rpc(&self->hsk, UNIT_IN_SERVICE, self->client_ip,
			self->server_ip, self->client_port, self->server_id + 2,
			5000, 2000);
	hinfo.rpc_info = (__u64)(uintptr_t)info;
	hinfo.rpc_info_length = sizeof(info);

	EXPECT_EQ(0, -homa_ioc_info(self->hsk.sock.sk_socket,
				    (unsigned long) &hinfo));
	EXPECT_EQ(2, hinfo.num_rpcs);
	EXPECT_EQ(self->server_id, info[0].id);
	EXPECT_EQ(self->server_id + 2, info[1].id);
}
TEST_F(homa_plumbing, homa_ioc_info__no_rpcs)
{
	struct homa_info hinfo;

	memset(&hinfo, 0, sizeof(hinfo));
	hinfo.num_rpcs = 44;
	EXPECT_EQ(0, -homa_ioc_info(self->hsk.sock.sk_socket,
				    (unsigned long) &hinfo));
	EXPECT_EQ(0, hinfo.num_rpcs);
}
TEST_F(homa_plumbing, homa_ioc_info__kmalloc_failure)
{
	struct homa_rpc_info info[10];
	struct homa_info hinfo;

	unit_server_rpc(&self->hsk, UNIT_IN_SERVICE, self->client_ip,
			self->server_ip, self->client_port, self->server_id,
			2000, 100);
	hinfo.rpc_info = (__u64)(uintptr_t)info;
	hinfo.rpc_info_length = sizeof(info);

	mock_kmalloc_errors = 1;
	EXPECT_EQ(ENOMEM, -homa_ioc_info(self->hsk.sock.sk_socket,
				    (unsigned long) &hinfo));
}
TEST_F(homa_plumbing, homa_ioc_info__ignore_dead_rpc)
{
	struct homa_rpc_info info[10];
	struct homa_info hinfo;
	struct homa_rpc *srpc;

	srpc = unit_server_rpc(&self->hsk, UNIT_IN_SERVICE, self->client_ip,
			self->server_ip, self->client_port, self->server_id,
			2000, 100);
	EXPECT_EQ(RPC_IN_SERVICE, srpc->state);
	srpc->state = RPC_DEAD;
	unit_server_rpc(&self->hsk, UNIT_IN_SERVICE, self->client_ip,
			self->server_ip, self->client_port, self->server_id + 2,
			5000, 2000);
	hinfo.rpc_info = (__u64)(uintptr_t)info;
	hinfo.rpc_info_length = sizeof(info);

	EXPECT_EQ(0, -homa_ioc_info(self->hsk.sock.sk_socket,
				    (unsigned long) &hinfo));
	EXPECT_EQ(1, hinfo.num_rpcs);
	EXPECT_EQ(self->server_id + 2, info[0].id);
	srpc->state = RPC_IN_SERVICE;
}
TEST_F(homa_plumbing, homa_ioc_info__new_rpcs_created_concurrently)
{
	struct homa_rpc_info info[10];
	struct homa_info hinfo;

	unit_server_rpc(&self->hsk, UNIT_IN_SERVICE, self->client_ip,
			self->server_ip, self->client_port, self->server_id,
			2000, 100);
	hinfo.rpc_info = (__u64)(uintptr_t)info;
	hinfo.rpc_info_length = sizeof(info);
	unit_hook_register(create_rpcs_hook);
	saved_self = self;

	EXPECT_EQ(0, -homa_ioc_info(self->hsk.sock.sk_socket,
				    (unsigned long) &hinfo));
	EXPECT_EQ(1, hinfo.num_rpcs);
	EXPECT_EQ(self->server_id, info[0].id);
}
TEST_F(homa_plumbing, homa_ioc_info__no_memory_for_rpc_info)
{
	struct homa_info hinfo;

	unit_server_rpc(&self->hsk, UNIT_IN_SERVICE, self->client_ip,
			self->server_ip, self->client_port, self->server_id,
			2000, 100);
	unit_server_rpc(&self->hsk, UNIT_IN_SERVICE, self->client_ip,
			self->server_ip, self->client_port, self->server_id + 2,
			5000, 2000);
	hinfo.rpc_info = (__u64)(uintptr_t)NULL;
	hinfo.rpc_info_length = 1000;

	EXPECT_EQ(0, -homa_ioc_info(self->hsk.sock.sk_socket,
				    (unsigned long) &hinfo));
	EXPECT_EQ(2, hinfo.num_rpcs);
}
TEST_F(homa_plumbing, homa_ioc_info__not_enough_space_for_all_rpcs)
{
	struct homa_rpc_info info[10];
	struct homa_info hinfo;

	unit_server_rpc(&self->hsk, UNIT_IN_SERVICE, self->client_ip,
			self->server_ip, self->client_port, self->server_id,
			2000, 100);
	unit_server_rpc(&self->hsk, UNIT_IN_SERVICE, self->client_ip,
			self->server_ip, self->client_port, self->server_id + 2,
			5000, 2000);
	memset(info, 0, sizeof(info));
	hinfo.rpc_info = (__u64)(uintptr_t)info;
	hinfo.rpc_info_length = sizeof(*info);

	EXPECT_EQ(0, -homa_ioc_info(self->hsk.sock.sk_socket,
				    (unsigned long) &hinfo));
	EXPECT_EQ(2, hinfo.num_rpcs);
	EXPECT_EQ(self->server_id, info[0].id);
	EXPECT_EQ(0, info[1].id);
}
TEST_F(homa_plumbing, homa_ioc_info__cant_copy_rpc_info_to_user)
{
	struct homa_rpc_info info[10];
	struct homa_info hinfo;

	unit_server_rpc(&self->hsk, UNIT_IN_SERVICE, self->client_ip,
			self->server_ip, self->client_port, self->server_id,
			2000, 100);
	unit_server_rpc(&self->hsk, UNIT_IN_SERVICE, self->client_ip,
			self->server_ip, self->client_port, self->server_id + 2,
			5000, 2000);
	unit_server_rpc(&self->hsk, UNIT_IN_SERVICE, self->client_ip,
			self->server_ip, self->client_port, self->server_id + 4,
			5000, 2000);
	memset(info, 0, sizeof(info));
	hinfo.rpc_info = (__u64)(uintptr_t)info;
	hinfo.rpc_info_length = sizeof(info);

	mock_copy_to_user_errors = 2;
	EXPECT_EQ(EFAULT, -homa_ioc_info(self->hsk.sock.sk_socket,
					 (unsigned long) &hinfo));
	EXPECT_STREQ("couldn't copy homa_rpc_info to user space: invalid or read-only address?",
		     self->hsk.error_msg);
	EXPECT_EQ(self->server_id, info[0].id);
	EXPECT_EQ(0, info[1].id);
	EXPECT_EQ(3, hinfo.num_rpcs);
}
TEST_F(homa_plumbing, homa_ioc_info__error_msg)
{
	struct homa_info hinfo;

	/* First call: no error message. */
	strcpy(hinfo.error_msg, "Bogus message");
	EXPECT_EQ(0, -homa_ioc_info(self->hsk.sock.sk_socket,
				    (unsigned long) &hinfo));
	EXPECT_STREQ("no error", hinfo.error_msg);

	/* Second call: there is a message. */
	homa_sock_set_msg(&self->hsk, "Sample error message");
	EXPECT_EQ(0, -homa_ioc_info(self->hsk.sock.sk_socket,
				    (unsigned long) &hinfo));
	EXPECT_STREQ("Sample error message", hinfo.error_msg);

	/* Third call: the message is too long. */
	homa_sock_set_msg(&self->hsk, "This message is very long; a lot longer "
				      "than you might think; so long that it "
				      "exceeds the available space for storing "
				      "messages in struct homa_info");
	EXPECT_EQ(0, -homa_ioc_info(self->hsk.sock.sk_socket,
				    (unsigned long) &hinfo));
	EXPECT_EQ(HOMA_ERROR_MSG_SIZE - 1, strlen(hinfo.error_msg));
}
TEST_F(homa_plumbing, homa_ioc_info__cant_copy_back_to_user_space)
{
	struct homa_info hinfo;

	mock_copy_to_user_errors = 1;
	EXPECT_EQ(EFAULT, -homa_ioc_info(self->hsk.sock.sk_socket,
					 (unsigned long) &hinfo));
	EXPECT_STREQ("couldn't copy homa_info to user space: read-only address?",
		     self->hsk.error_msg);
}

TEST_F(homa_plumbing, homa_ioc_release__invalid_args_address)
{
	mock_copy_data_errors = 1;
	EXPECT_EQ(EFAULT, -homa_ioc_release(self->hsk.sock.sk_socket,
					    (unsigned long)&self->recvmsg_args));
	EXPECT_STREQ("invalid address for HOMAIOCRELEASE arguments",
		     self->hsk.error_msg);
}
TEST_F(homa_plumbing, homa_ioctl_release__invalid_count)
{
	self->recvmsg_args.num_bpages = HOMA_MAX_BPAGES + 1;
	EXPECT_EQ(-EINVAL, homa_ioctl(self->hsk.sock.sk_socket,
		  HOMAIOCRELEASE, (unsigned long)&self->recvmsg_args));
	EXPECT_STREQ("invalid HOMAIOCRELEASE arguments", self->hsk.error_msg);
	self->recvmsg_args.num_bpages = 0;
}
TEST_F(homa_plumbing, homa_ioc_release__no_buffer_region)
{
	struct homa_pool *pool = self->hsk.buffer_pool;
	char __user *saved_region = pool->region;

	pool->region = NULL;
	self->recvmsg_args.num_bpages = 2;
	EXPECT_EQ(EINVAL, -homa_ioc_release(self->hsk.sock.sk_socket,
					    (unsigned long)&self->recvmsg_args));
	EXPECT_STREQ("SO_HOMA_RECVBUF socket option has not been set",
		     self->hsk.error_msg);
	pool->region = saved_region;
}
TEST_F(homa_plumbing, homa_ioctl_release__success)
{
	struct homa_rpc *crpc;
	int saved_num_free;
	int i;

	crpc = unit_client_rpc(&self->hsk, UNIT_RCVD_ONE_PKT, self->client_ip,
			       self->server_ip, self->server_port,
			       self->client_id, 100, 10000);
	ASSERT_NE(NULL, crpc);

	saved_num_free = self->hsk.buffer_pool->free_bpages;
	EXPECT_EQ(0, homa_pool_get_pages(crpc, 5,
					 self->recvmsg_args.bpage_offsets));
	EXPECT_EQ(saved_num_free - 5, self->hsk.buffer_pool->free_bpages);
	self->recvmsg_args.num_bpages = 5;
	for (i = 0; i < 5; i++)
		self->recvmsg_args.bpage_offsets[i] <<= HOMA_BPAGE_SHIFT;
	EXPECT_EQ(0, -homa_ioc_release(self->hsk.sock.sk_socket,
		  		      (unsigned long)&self->recvmsg_args));
	EXPECT_EQ(saved_num_free, self->hsk.buffer_pool->free_bpages);
}
TEST_F(homa_plumbing, homa_ioctl_release__bogus_offset)
{
	self->recvmsg_args.num_bpages = 1;
	self->recvmsg_args.bpage_offsets[0] = INT_MAX;
	EXPECT_EQ(EINVAL, -homa_ioc_release(self->hsk.sock.sk_socket,
					    (unsigned long)&self->recvmsg_args));
	EXPECT_STREQ("error while releasing buffer pages",
		     self->hsk.error_msg);
}

TEST_F(homa_plumbing, homa_ioctl__HOMAIOCINFO)
{
	struct homa_info hinfo;

	hinfo.rpc_info = (__u64)(uintptr_t)NULL;
	homa_sock_set_msg(&self->hsk, "Sample error message");
	EXPECT_EQ(0, -homa_ioctl(self->hsk.sock.sk_socket, HOMAIOCINFO,
		  (unsigned long) &hinfo));
	EXPECT_STREQ("Sample error message", hinfo.error_msg);
}
TEST_F(homa_plumbing, homa_ioctl__unknown_ioctl_command)
{
	EXPECT_EQ(EINVAL, -homa_ioctl(self->hsk.sock.sk_socket, 47, 0));
	EXPECT_STREQ("ioctl opcode isn't supported by Homa",
		     self->hsk.error_msg);
}

TEST_F(homa_plumbing, homa_socket__success)
{
	struct homa_sock hsk;

	memset(&hsk, 0, sizeof(hsk));
	hsk.sock.sk_net.net = mock_net_for_hnet(self->hnet);
	refcount_set(&hsk.sock.sk_wmem_alloc, 1);

	/* The following initialization is normally done by mock_sock_init. */
	atomic_set(&hsk.sock.sk_refcnt.refs, 1);
	hsk.sock.sk_state_change = mock_state_change;
	hsk.sock.sk_destruct = mock_sk_destruct;

	EXPECT_EQ(0, homa_socket(&hsk.sock));
	unit_sock_destroy(&hsk);
}
TEST_F(homa_plumbing, homa_socket__homa_sock_init_failure)
{
	struct homa_sock hsk;

	memset(&hsk, 0, sizeof(hsk));
	hsk.sock.sk_net.net = mock_net_for_hnet(self->hnet);
	refcount_set(&hsk.sock.sk_wmem_alloc, 1);
	mock_kmalloc_errors = 1;
	EXPECT_EQ(ENOMEM, -homa_socket(&hsk.sock));
}

TEST_F(homa_plumbing, homa_setsockopt__bad_level)
{
	EXPECT_EQ(ENOPROTOOPT, -homa_setsockopt(&self->hsk.sock, 0, 0,
		self->optval, sizeof(struct homa_rcvbuf_args)));
	EXPECT_STREQ("homa_setsockopt invoked with level not IPPROTO_HOMA",
		     self->hsk.error_msg);
}
TEST_F(homa_plumbing, homa_setsockopt__recvbuf_bad_optlen)
{
	EXPECT_EQ(EINVAL, -homa_setsockopt(&self->hsk.sock, IPPROTO_HOMA,
			SO_HOMA_RCVBUF, self->optval,
			sizeof(struct homa_rcvbuf_args) - 1));
	EXPECT_STREQ("invalid optlen argument: must be sizeof(struct homa_rcvbuf_args)",
		     self->hsk.error_msg);
}
TEST_F(homa_plumbing, homa_setsockopt__recvbuf_copy_from_sockptr_fails)
{
	mock_copy_data_errors = 1;
	EXPECT_EQ(EFAULT, -homa_setsockopt(&self->hsk.sock, IPPROTO_HOMA,
			SO_HOMA_RCVBUF, self->optval,
			sizeof(struct homa_rcvbuf_args)));
	EXPECT_STREQ("invalid address for homa_rcvbuf_args",
		     self->hsk.error_msg);
}
TEST_F(homa_plumbing, homa_setsockopt__recvbuf_region_not_writable)
{
	struct homa_rcvbuf_args args;
	char buffer[100];

	args.start = (uintptr_t)buffer;
	args.length = 5*HOMA_BPAGE_SIZE;
	self->optval.user = &args;
	mock_copy_to_user_errors = 1;
	EXPECT_EQ(EFAULT, -homa_setsockopt(&self->hsk.sock, IPPROTO_HOMA,
			SO_HOMA_RCVBUF, self->optval,
			sizeof(struct homa_rcvbuf_args)));
	EXPECT_STREQ("receive buffer region is not writable",
		     self->hsk.error_msg);
}
TEST_F(homa_plumbing, homa_setsockopt__recvbuf_region_unchanged_after_error)
{
	struct homa_rcvbuf_args args;
	char buffer[20];

	memset(buffer, 'x', sizeof(buffer) - 1);
	buffer[sizeof(buffer) - 1] = 0;
	args.start = (uintptr_t)(buffer + 1);
	args.length = 64*HOMA_BPAGE_SIZE;
	self->optval.user = &args;
	EXPECT_EQ(EINVAL, -homa_setsockopt(&self->hsk.sock, IPPROTO_HOMA,
			SO_HOMA_RCVBUF, self->optval,
			sizeof(struct homa_rcvbuf_args)));
	EXPECT_STREQ("buffer pool is not page aligned", self->hsk.error_msg);
	EXPECT_STREQ("xxxxxxxxxxxxxxxxxxx", buffer);
}
TEST_F(homa_plumbing, homa_setsockopt__recvbuf_success)
{
	struct homa_rcvbuf_args args;
	char buffer[5000];

	args.start = (((uintptr_t)(buffer + PAGE_SIZE - 1))
			& ~(PAGE_SIZE - 1));
	args.length = 64*HOMA_BPAGE_SIZE;
	self->optval.user = &args;
	homa_pool_free(self->hsk.buffer_pool);
	self->hsk.buffer_pool = homa_pool_alloc(&self->hsk);
	EXPECT_EQ(0, -homa_setsockopt(&self->hsk.sock, IPPROTO_HOMA,
			SO_HOMA_RCVBUF, self->optval,
			sizeof(struct homa_rcvbuf_args)));
	EXPECT_EQ(args.start, (uintptr_t)self->hsk.buffer_pool->region);
	EXPECT_EQ(64, self->hsk.buffer_pool->num_bpages);
#ifndef __STRIP__ /* See strip.py */
	EXPECT_EQ(1, homa_metrics_per_cpu()->so_set_buf_calls);
#endif /* See strip.py */
}
TEST_F(homa_plumbing, homa_setsockopt__server_bad_optlen)
{
	EXPECT_EQ(EINVAL, -homa_setsockopt(&self->hsk.sock, IPPROTO_HOMA,
			SO_HOMA_SERVER, self->optval, sizeof(int) - 1));
	EXPECT_STREQ("invalid optlen argument: must be sizeof(int)",
		     self->hsk.error_msg);
}
TEST_F(homa_plumbing, homa_setsockopt__server_copy_from_sockptr_fails)
{
	mock_copy_data_errors = 1;
	EXPECT_EQ(EFAULT, -homa_setsockopt(&self->hsk.sock, IPPROTO_HOMA,
			SO_HOMA_SERVER, self->optval, sizeof(int)));
	EXPECT_STREQ("invalid address for SO_HOMA_SERVER value",
		     self->hsk.error_msg);
}
TEST_F(homa_plumbing, homa_setsockopt__server_success)
{
	int arg = 7;

	self->optval.user = &arg;
	EXPECT_EQ(0, -homa_setsockopt(&self->hsk.sock, IPPROTO_HOMA,
			SO_HOMA_SERVER, self->optval, sizeof(int)));
	EXPECT_EQ(1, self->hsk.is_server);

	arg = 0;
	EXPECT_EQ(0, -homa_setsockopt(&self->hsk.sock, IPPROTO_HOMA,
			SO_HOMA_SERVER, self->optval, sizeof(int)));
	EXPECT_EQ(0, self->hsk.is_server);
}
TEST_F(homa_plumbing, homa_setsockopt__bad_optname)
{
	EXPECT_EQ(ENOPROTOOPT, -homa_setsockopt(&self->hsk.sock, IPPROTO_HOMA, 0,
		self->optval, sizeof(struct homa_rcvbuf_args)));
	EXPECT_STREQ("setsockopt option not supported by Homa",
		     self->hsk.error_msg);
}

TEST_F(homa_plumbing, homa_getsockopt__recvbuf_success)
{
	struct homa_rcvbuf_args val;
	int size = sizeof(val) + 10;

	homa_pool_free(self->hsk.buffer_pool);
	self->hsk.buffer_pool = homa_pool_alloc(&self->hsk);
	EXPECT_EQ(0, -homa_pool_set_region(self->hsk.buffer_pool,
					   (void *)0x40000,
					   100*HOMA_BPAGE_SIZE + 1000));
	EXPECT_EQ(0, -homa_getsockopt(&self->hsk.sock, IPPROTO_HOMA,
		  SO_HOMA_RCVBUF, (char *)&val, &size));
	EXPECT_EQ(0x40000, val.start);
	EXPECT_EQ(100*HOMA_BPAGE_SIZE, val.length);
	EXPECT_EQ(sizeof(val), size);
}
TEST_F(homa_plumbing, homa_getsockopt__cant_read_size)
{
	struct homa_rcvbuf_args val;
	int size = sizeof(val);

	mock_copy_data_errors = 1;
	EXPECT_EQ(EFAULT, -homa_getsockopt(&self->hsk.sock, 0, SO_HOMA_RCVBUF,
		(char *)&val, &size));
	EXPECT_STREQ("invalid address for optlen argument to getsockopt",
		     self->hsk.error_msg);
}
TEST_F(homa_plumbing, homa_getsockopt__bad_level)
{
	struct homa_rcvbuf_args val;
	int size = sizeof(val);

	EXPECT_EQ(ENOPROTOOPT, -homa_getsockopt(&self->hsk.sock, 0, SO_HOMA_RCVBUF,
		(char *)&val, &size));
	EXPECT_STREQ("homa_getsockopt invoked with level not IPPROTO_HOMA",
		     self->hsk.error_msg);
}
TEST_F(homa_plumbing, homa_getsockopt__recvbuf_bad_length)
{
	struct homa_rcvbuf_args val;
	int size = sizeof(val) - 1;

	EXPECT_EQ(EINVAL, -homa_getsockopt(&self->hsk.sock, IPPROTO_HOMA,
		  SO_HOMA_RCVBUF, (char *)&val, &size));
	EXPECT_STREQ("invalid optlen argument: must be sizeof(struct homa_rcvbuf_args)",
		     self->hsk.error_msg);
}
TEST_F(homa_plumbing, homa_getsockopt__server_bad_length)
{
	int is_server;
	int size = sizeof(is_server) - 1;

	EXPECT_EQ(EINVAL, -homa_getsockopt(&self->hsk.sock, IPPROTO_HOMA,
		  SO_HOMA_SERVER, (char *)&is_server, &size));
	EXPECT_STREQ("invalid optlen argument: must be sizeof(int)",
		     self->hsk.error_msg);
}
TEST_F(homa_plumbing, homa_getsockopt__server_success)
{
	int is_server;
	int size = sizeof(is_server);

	self->hsk.is_server = 1;
	EXPECT_EQ(0, -homa_getsockopt(&self->hsk.sock, IPPROTO_HOMA,
		  SO_HOMA_SERVER, (char *)&is_server, &size));
	EXPECT_EQ(1, is_server);
	EXPECT_EQ(sizeof(int), size);

	self->hsk.is_server = 0;
	size = 20;
	EXPECT_EQ(0, -homa_getsockopt(&self->hsk.sock, IPPROTO_HOMA,
		  SO_HOMA_SERVER, (char *)&is_server, &size));
	EXPECT_EQ(0, is_server);
	EXPECT_EQ(sizeof(int), size);
}
TEST_F(homa_plumbing, homa_getsockopt__bad_optname)
{
	struct homa_rcvbuf_args val;
	int size = sizeof(val);

	EXPECT_EQ(ENOPROTOOPT, -homa_getsockopt(&self->hsk.sock, IPPROTO_HOMA,
		  SO_HOMA_RCVBUF-1, (char *)&val, &size));
	EXPECT_STREQ("getsockopt option not supported by Homa",
		     self->hsk.error_msg);
}
TEST_F(homa_plumbing, homa_getsockopt__cant_copy_out_size)
{
	struct homa_rcvbuf_args val = {.start = 0, .length = 0};
	int size = sizeof(val) + 10;

	mock_copy_to_user_errors = 1;

	EXPECT_EQ(EFAULT, -homa_getsockopt(&self->hsk.sock, IPPROTO_HOMA,
		  SO_HOMA_RCVBUF, (char *)&val, &size));
	EXPECT_STREQ("couldn't update optlen argument to getsockopt: read-only?",
		     self->hsk.error_msg);
	EXPECT_EQ(0, val.start);
	EXPECT_EQ(sizeof(val) + 10, size);
}
TEST_F(homa_plumbing, homa_getsockopt__cant_copy_out_value)
{
	struct homa_rcvbuf_args val = {.start = 0, .length = 0};
	int size = sizeof(val) + 10;

	mock_copy_to_user_errors = 2;

	EXPECT_EQ(EFAULT, -homa_getsockopt(&self->hsk.sock, IPPROTO_HOMA,
		  SO_HOMA_RCVBUF, (char *)&val, &size));
	EXPECT_STREQ("couldn't update optval argument to getsockopt: read-only?",
		     self->hsk.error_msg);
	EXPECT_EQ(0, val.start);
	EXPECT_EQ(sizeof(val), size);
}

TEST_F(homa_plumbing, homa_sendmsg__msg_name_null)
{
	self->sendmsg_hdr.msg_name = NULL;
	EXPECT_EQ(EINVAL, -homa_sendmsg(&self->hsk.inet.sk,
		&self->sendmsg_hdr, self->sendmsg_hdr.msg_iter.count));
	EXPECT_STREQ("no msg_name passed to sendmsg",
		     self->hsk.error_msg);
	EXPECT_EQ(0, unit_list_length(&self->hsk.active_rpcs));
}
TEST_F(homa_plumbing, homa_sendmsg__invalid_msg_control)
{
	/* First attempt: msg_control is in user space. */
	self->sendmsg_hdr.msg_control_is_user = 1;
	EXPECT_EQ(EINVAL, -homa_sendmsg(&self->hsk.inet.sk,
		&self->sendmsg_hdr, self->sendmsg_hdr.msg_iter.count));
	EXPECT_STREQ("invalid msg_controllen in sendmsg", self->hsk.error_msg);

	/* Second attempt: msg_control is NULL. */
	self->sendmsg_hdr.msg_control_is_user = 0;
	self->sendmsg_hdr.msg_control = NULL;
	self->hsk.error_msg = NULL;
	EXPECT_EQ(EINVAL, -homa_sendmsg(&self->hsk.inet.sk,
		&self->sendmsg_hdr, self->sendmsg_hdr.msg_iter.count));
	EXPECT_STREQ("invalid msg_controllen in sendmsg", self->hsk.error_msg);

	/* Third attempt: msg_controllen is wrong. */
	self->sendmsg_hdr.msg_control = &self->sendmsg_args;
	self->sendmsg_hdr.msg_controllen = sizeof(self->sendmsg_args) - 1;
	self->hsk.error_msg = NULL;
	EXPECT_EQ(EINVAL, -homa_sendmsg(&self->hsk.inet.sk,
		&self->sendmsg_hdr, self->sendmsg_hdr.msg_iter.count));
	EXPECT_STREQ("invalid msg_controllen in sendmsg", self->hsk.error_msg);
	EXPECT_EQ(0, unit_list_length(&self->hsk.active_rpcs));
}
TEST_F(homa_plumbing, homa_sendmsg__illegal_flag)
{
	self->sendmsg_args.flags = 4;
	EXPECT_EQ(EINVAL, -homa_sendmsg(&self->hsk.inet.sk,
		&self->sendmsg_hdr, self->sendmsg_hdr.msg_iter.count));
	EXPECT_STREQ("reserved fields in homa_sendmsg_args must be zero",
		     self->hsk.error_msg);
	EXPECT_EQ(0, unit_list_length(&self->hsk.active_rpcs));
}
TEST_F(homa_plumbing, homa_sendmsg__nonzero_reserved_field)
{
	self->sendmsg_args.reserved = 0x1000;
	EXPECT_EQ(EINVAL, -homa_sendmsg(&self->hsk.inet.sk,
		&self->sendmsg_hdr, self->sendmsg_hdr.msg_iter.count));
	EXPECT_STREQ("reserved fields in homa_sendmsg_args must be zero",
		     self->hsk.error_msg);
	EXPECT_EQ(0, unit_list_length(&self->hsk.active_rpcs));
}
TEST_F(homa_plumbing, homa_sendmsg__bad_address_family)
{
	self->client_addr.in4.sin_family = 1;
	EXPECT_EQ(EAFNOSUPPORT, -homa_sendmsg(&self->hsk.inet.sk,
		&self->sendmsg_hdr, self->sendmsg_hdr.msg_iter.count));
	EXPECT_STREQ("address family in sendmsg address must match the socket",
		     self->hsk.error_msg);
	EXPECT_EQ(0, unit_list_length(&self->hsk.active_rpcs));
}
TEST_F(homa_plumbing, homa_sendmsg__address_too_short)
{
	self->client_addr.in4.sin_family = AF_INET;
	self->hsk.inet.sk.sk_family = AF_INET;
	self->sendmsg_hdr.msg_namelen = sizeof(struct sockaddr_in) - 1;
	EXPECT_EQ(EINVAL, -homa_sendmsg(&self->hsk.inet.sk,
		&self->sendmsg_hdr, self->sendmsg_hdr.msg_iter.count));
	EXPECT_STREQ("msg_namelen too short", self->hsk.error_msg);
	EXPECT_EQ(0, unit_list_length(&self->hsk.active_rpcs));

	self->client_addr.in4.sin_family = AF_INET6;
	self->hsk.inet.sk.sk_family = AF_INET6;
	self->sendmsg_hdr.msg_namelen = sizeof(struct sockaddr_in6) - 1;
	EXPECT_EQ(EINVAL, -homa_sendmsg(&self->hsk.inet.sk,
		&self->sendmsg_hdr, self->sendmsg_hdr.msg_iter.count));
	EXPECT_STREQ("msg_namelen too short", self->hsk.error_msg);
	EXPECT_EQ(0, unit_list_length(&self->hsk.active_rpcs));
}
TEST_F(homa_plumbing, homa_sendmsg__zero_length_message)
{
	self->sendmsg_hdr.msg_iter.count = 0;
	EXPECT_EQ(EINVAL, -homa_sendmsg(&self->hsk.inet.sk,
		&self->sendmsg_hdr, self->sendmsg_hdr.msg_iter.count));
	EXPECT_STREQ("message has length zero", self->hsk.error_msg);
	EXPECT_EQ(0, unit_list_length(&self->hsk.active_rpcs));
}
TEST_F(homa_plumbing, homa_sendmsg__message_too_long)
{
	self->sendmsg_hdr.msg_iter.count = HOMA_MAX_MESSAGE_LENGTH+1;
	EXPECT_EQ(EINVAL, -homa_sendmsg(&self->hsk.inet.sk,
		&self->sendmsg_hdr, self->sendmsg_hdr.msg_iter.count));
	EXPECT_STREQ("message length exceeded HOMA_MAX_MESSAGE_LENGTH",
		     self->hsk.error_msg);
	EXPECT_EQ(0, unit_list_length(&self->hsk.active_rpcs));
}
TEST_F(homa_plumbing, homa_sendmsg__error_in_homa_rpc_alloc_client)
{
	mock_kmalloc_errors = 2;
	EXPECT_EQ(ENOMEM, -homa_sendmsg(&self->hsk.inet.sk,
		&self->sendmsg_hdr, self->sendmsg_hdr.msg_iter.count));
	EXPECT_STREQ("couldn't allocate memory for homa_route",
		     self->hsk.error_msg);
	EXPECT_EQ(0, unit_list_length(&self->hsk.active_rpcs));
}
TEST_F(homa_plumbing, homa_sendmsg__error_in_homa_message_out_init_for_request)
{
	mock_mtu = 50;
	EXPECT_EQ(EHOSTUNREACH, -homa_sendmsg(&self->hsk.inet.sk,
		&self->sendmsg_hdr, self->sendmsg_hdr.msg_iter.count));
	EXPECT_STREQ("route has MTU too small for Homa", self->hsk.error_msg);
	EXPECT_EQ(0, unit_list_length(&self->hsk.active_rpcs));
}
TEST_F(homa_plumbing, homa_sendmsg__request_no_id_out)
{
	atomic64_set(&self->homa.next_outgoing_id, 1234);
	EXPECT_EQ(self->sendmsg_hdr.msg_iter.count,
		  homa_sendmsg(&self->hsk.inet.sk, &self->sendmsg_hdr,
			       self->sendmsg_hdr.msg_iter.count));
	EXPECT_SUBSTR("xmit DATA 200@0", unit_log_get());
	EXPECT_NOSUBSTR("_copy_to_user copied", unit_log_get());
	EXPECT_EQ(1, unit_list_length(&self->hsk.active_rpcs));
}
TEST_F(homa_plumbing, homa_sendmsg__cant_store_id)
{
	u64 id = 0;

	mock_copy_to_user_errors = 1;
	atomic64_set(&self->homa.next_outgoing_id, 1234);
	self->sendmsg_args.id_out = (uintptr_t)&id;
	EXPECT_EQ(EFAULT, -homa_sendmsg(&self->hsk.inet.sk,
		&self->sendmsg_hdr, self->sendmsg_hdr.msg_iter.count));
	EXPECT_STREQ("couldn't store RPC id at id_out for sendmsg",
		     self->hsk.error_msg);
	EXPECT_EQ(0, id);
	EXPECT_SUBSTR("xmit DATA 200@0", unit_log_get());
	EXPECT_EQ(0, unit_list_length(&self->hsk.active_rpcs));
}
TEST_F(homa_plumbing, homa_sendmsg__request_sent_successfully)
{
	struct homa_rpc *crpc;
	u64 id = 0;

	atomic64_set(&self->homa.next_outgoing_id, 1234);
	self->sendmsg_args.completion_cookie = 88888;
	self->sendmsg_args.id_out = (uintptr_t)&id;
	EXPECT_EQ(self->sendmsg_hdr.msg_iter.count,
		  homa_sendmsg(&self->hsk.inet.sk, &self->sendmsg_hdr,
			       self->sendmsg_hdr.msg_iter.count));
	EXPECT_SUBSTR("xmit DATA 200@0", unit_log_get());
	EXPECT_EQ(1234L, id);
	ASSERT_EQ(1, unit_list_length(&self->hsk.active_rpcs));
	crpc = homa_rpc_find_client(&self->hsk, id);
	ASSERT_NE(NULL, crpc);
	EXPECT_EQ(88888, crpc->completion_cookie);
	homa_rpc_unlock(crpc);
}
#ifndef __STRIP__ /* See strip.py */
TEST_F(homa_plumbing, homa_sendmsg__request_metrics)
{
	EXPECT_EQ(self->sendmsg_hdr.msg_iter.count,
		  homa_sendmsg(&self->hsk.inet.sk, &self->sendmsg_hdr,
			       self->sendmsg_hdr.msg_iter.count));
	EXPECT_EQ(1, homa_metrics_per_cpu()->client_requests_started);
	EXPECT_EQ(200, homa_metrics_per_cpu()->client_request_bytes_started);
}
#endif /* See strip.py */
TEST_F(homa_plumbing, homa_sendmsg__response_nonzero_completion_cookie)
{
	struct homa_rpc *srpc = unit_server_rpc(&self->hsk, UNIT_IN_SERVICE,
			self->client_ip, self->server_ip, self->client_port,
			self->server_id, 2000, 100);

	self->sendmsg_args.id = self->server_id;
	self->sendmsg_args.completion_cookie = 12345;
	EXPECT_EQ(EINVAL, -homa_sendmsg(&self->hsk.inet.sk,
		&self->sendmsg_hdr, self->sendmsg_hdr.msg_iter.count));
	EXPECT_STREQ("completion_cookie must be zero when sending responses",
		     self->hsk.error_msg);
	EXPECT_EQ(RPC_IN_SERVICE, srpc->state);
	EXPECT_EQ(1, unit_list_length(&self->hsk.active_rpcs));
}
TEST_F(homa_plumbing, homa_sendmsg__response_cant_find_rpc)
{
	struct homa_rpc *srpc = unit_server_rpc(&self->hsk, UNIT_IN_SERVICE,
			self->client_ip, self->server_ip, self->client_port,
			self->server_id, 2000, 100);

	self->sendmsg_args.id = self->server_id + 1;
	EXPECT_EQ(0, homa_sendmsg(&self->hsk.inet.sk,
		&self->sendmsg_hdr, self->sendmsg_hdr.msg_iter.count));
	EXPECT_EQ(RPC_IN_SERVICE, srpc->state);
	EXPECT_EQ(1, unit_list_length(&self->hsk.active_rpcs));
}
TEST_F(homa_plumbing, homa_sendmsg__response_error_in_rpc)
{
	struct homa_rpc *srpc = unit_server_rpc(&self->hsk, UNIT_IN_SERVICE,
			self->client_ip, self->server_ip, self->client_port,
			self->server_id, 2000, 100);

	self->sendmsg_args.id = srpc->id;
	srpc->error = -ENOMEM;
	EXPECT_EQ(ENOMEM, -homa_sendmsg(&self->hsk.inet.sk,
		&self->sendmsg_hdr, self->sendmsg_hdr.msg_iter.count));
	EXPECT_STREQ("RPC has failed, so can't send response",
		     self->hsk.error_msg);
	EXPECT_EQ(RPC_DEAD, srpc->state);
	EXPECT_EQ(0, unit_list_length(&self->hsk.active_rpcs));
}
TEST_F(homa_plumbing, homa_sendmsg__response_wrong_state)
{
	struct homa_rpc *srpc = unit_server_rpc(&self->hsk, UNIT_RCVD_ONE_PKT,
			self->client_ip, self->server_ip, self->client_port,
			self->server_id, 2000, 100);

	self->sendmsg_args.id = self->server_id;
	EXPECT_EQ(EINVAL, -homa_sendmsg(&self->hsk.inet.sk,
		&self->sendmsg_hdr, self->sendmsg_hdr.msg_iter.count));
	EXPECT_STREQ("RPC is not in a state where a response can be sent",
		     self->hsk.error_msg);
	EXPECT_EQ(RPC_INCOMING, srpc->state);
	EXPECT_EQ(1, unit_list_length(&self->hsk.active_rpcs));
}
TEST_F(homa_plumbing, homa_sendmsg__error_in_homa_message_out_init_for_response)
{
	struct homa_rpc *srpc = unit_server_rpc(&self->hsk, UNIT_IN_SERVICE,
			self->client_ip, self->server_ip, self->client_port,
			self->server_id, 2000, 100);

	mock_mtu = 50;
	self->sendmsg_args.id = self->server_id;
	EXPECT_EQ(EHOSTUNREACH, -homa_sendmsg(&self->hsk.inet.sk,
		&self->sendmsg_hdr, self->sendmsg_hdr.msg_iter.count));
	EXPECT_STREQ("route has MTU too small for Homa", self->hsk.error_msg);
	EXPECT_EQ(RPC_DEAD, srpc->state);
	EXPECT_EQ(0, unit_list_length(&self->hsk.active_rpcs));
}
TEST_F(homa_plumbing, homa_sendmsg__homa_tx_copy_from_user_returns_error)
{
	struct homa_rpc *srpc = unit_server_rpc(&self->hsk, UNIT_IN_SERVICE,
			self->client_ip, self->server_ip, self->client_port,
			self->server_id, 2000, 100);

	self->sendmsg_args.id = self->server_id;
	mock_copy_data_errors = 1;
	EXPECT_EQ(EFAULT, -homa_sendmsg(&self->hsk.inet.sk,
		&self->sendmsg_hdr, self->sendmsg_hdr.msg_iter.count));
	EXPECT_STREQ("error copying response message data from user space",
		     self->hsk.error_msg);
	EXPECT_EQ(RPC_DEAD, srpc->state);
	EXPECT_EQ(0, unit_list_length(&self->hsk.active_rpcs));
}
TEST_F(homa_plumbing, homa_sendmsg__rpc_freed_during_homa_tx_copy_from_user)
{
	struct homa_rpc *srpc = unit_server_rpc(&self->hsk, UNIT_IN_SERVICE,
			self->client_ip, self->server_ip, self->client_port,
			self->server_id, 2000, 100);

	unit_hook_register(unlock_hook);
	hook_rpc = srpc;
	self->sendmsg_args.id = self->server_id;
	EXPECT_EQ(self->sendmsg_hdr.msg_iter.count,
		  homa_sendmsg(&self->hsk.inet.sk, &self->sendmsg_hdr,
			       self->sendmsg_hdr.msg_iter.count));
	EXPECT_EQ(RPC_DEAD, srpc->state);
	EXPECT_EQ(0, unit_list_length(&self->hsk.active_rpcs));
}
TEST_F(homa_plumbing, homa_sendmsg__response_succeeds)
{
	struct homa_rpc *srpc = unit_server_rpc(&self->hsk, UNIT_IN_SERVICE,
			self->client_ip, self->server_ip, self->client_port,
			self->server_id, 2000, 100);

	self->sendmsg_args.id = self->server_id;
	EXPECT_EQ(self->sendmsg_hdr.msg_iter.count,
		  homa_sendmsg(&self->hsk.inet.sk, &self->sendmsg_hdr,
			       self->sendmsg_hdr.msg_iter.count));
	EXPECT_SUBSTR("xmit DATA 200@0", unit_log_get());
	EXPECT_EQ(RPC_OUTGOING, srpc->state);
	EXPECT_EQ(1, unit_list_length(&self->hsk.active_rpcs));
}
#ifndef __STRIP__ /* See strip.py */
TEST_F(homa_plumbing, homa_sendmsg__response_metrics)
{
	unit_server_rpc(&self->hsk, UNIT_IN_SERVICE,
			self->client_ip, self->server_ip, self->client_port,
			self->server_id, 2000, 100);
	self->sendmsg_args.id = self->server_id;
	EXPECT_EQ(self->sendmsg_hdr.msg_iter.count,
		  homa_sendmsg(&self->hsk.inet.sk, &self->sendmsg_hdr,
			       self->sendmsg_hdr.msg_iter.count));
	EXPECT_EQ(1, homa_metrics_per_cpu()->server_responses_started);
	EXPECT_EQ(200, homa_metrics_per_cpu()->server_response_bytes_started);
}
#endif /* See strip.py */

TEST_F(homa_plumbing, homa_recvmsg__wrong_args_length)
{
	self->recvmsg_hdr.msg_controllen -= 1;
	EXPECT_EQ(EINVAL, -homa_recvmsg(&self->hsk.inet.sk, &self->recvmsg_hdr,
			0, 0, &self->recvmsg_hdr.msg_namelen));
	EXPECT_STREQ("invalid msg_controllen in recvmsg",
		     self->hsk.error_msg);
}
TEST_F(homa_plumbing, homa_recvmsg__cant_read_args)
{
	mock_copy_data_errors = 1;
	EXPECT_EQ(EFAULT, -homa_recvmsg(&self->hsk.inet.sk, &self->recvmsg_hdr,
			0, 0, &self->recvmsg_hdr.msg_namelen));
	EXPECT_STREQ("invalid address for msg_control argument to recvmsg",
		     self->hsk.error_msg);
}
TEST_F(homa_plumbing, homa_recvmsg__clear_cookie)
{
	// Make sure that the completion_cookie will be zero if anything
	// goes wrong with the receive.
	self->recvmsg_args.completion_cookie = 12345;
	self->recvmsg_args.num_bpages = 1000000;
	EXPECT_EQ(EINVAL, -homa_recvmsg(&self->hsk.inet.sk, &self->recvmsg_hdr,
			0, 0, &self->recvmsg_hdr.msg_namelen));
	EXPECT_EQ(0, self->recvmsg_args.completion_cookie);
	self->recvmsg_args.num_bpages = 0;
}
TEST_F(homa_plumbing, homa_recvmsg__num_bpages_too_large)
{
	self->recvmsg_args.num_bpages = HOMA_MAX_BPAGES + 1;
	EXPECT_EQ(EINVAL, -homa_recvmsg(&self->hsk.inet.sk, &self->recvmsg_hdr,
			0, 0, &self->recvmsg_hdr.msg_namelen));
	EXPECT_STREQ("num_pages exceeds HOMA_MAX_BPAGES", self->hsk.error_msg);
	EXPECT_EQ(HOMA_MAX_BPAGES + 1, self->recvmsg_args.num_bpages);
	self->recvmsg_args.num_bpages = 0;
}
TEST_F(homa_plumbing, homa_recvmsg__reserved_not_zero)
{
	self->recvmsg_args.reserved = 1;
	self->recvmsg_args.num_bpages = 10;
	EXPECT_EQ(EINVAL, -homa_recvmsg(&self->hsk.inet.sk, &self->recvmsg_hdr,
			0, 0, &self->recvmsg_hdr.msg_namelen));
	EXPECT_STREQ("reserved fields in homa_recvmsg_args must be zero",
		     self->hsk.error_msg);
	EXPECT_EQ(10, self->recvmsg_args.num_bpages);
	self->recvmsg_args.num_bpages = 0;
}
TEST_F(homa_plumbing, homa_recvmsg__no_buffer_region)
{
	struct homa_pool *pool = self->hsk.buffer_pool;
	char __user *saved_region = pool->region;

	pool->region = NULL;
	self->recvmsg_args.num_bpages = 10;
	EXPECT_EQ(EINVAL, -homa_recvmsg(&self->hsk.inet.sk, &self->recvmsg_hdr,
			0, 0, &self->recvmsg_hdr.msg_namelen));
	EXPECT_STREQ("SO_HOMA_RECVBUF socket option has not been set",
		     self->hsk.error_msg);
	pool->region = saved_region;
	EXPECT_EQ(10, self->recvmsg_args.num_bpages);
	self->recvmsg_args.num_bpages = 0;
}
TEST_F(homa_plumbing, homa_recvmsg__release_buffers)
{
	struct homa_rpc *crpc;

	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
			       self->server_ip, self->server_port,
			       self->client_id, 20000, 1600);
	EXPECT_NE(NULL, crpc);

	EXPECT_EQ(0, -homa_pool_get_pages(crpc, 2,
		  self->recvmsg_args.bpage_offsets));
	EXPECT_EQ(1, atomic_read(&self->hsk.buffer_pool->refs[0]));
	EXPECT_EQ(1, atomic_read(&self->hsk.buffer_pool->refs[1]));
	self->recvmsg_args.num_bpages = 2;
	self->recvmsg_args.bpage_offsets[0] = 0;
	self->recvmsg_args.bpage_offsets[1] = HOMA_BPAGE_SIZE;

	EXPECT_EQ(EAGAIN, -homa_recvmsg(&self->hsk.inet.sk, &self->recvmsg_hdr,
			0, MSG_DONTWAIT, &self->recvmsg_hdr.msg_namelen));
	EXPECT_EQ(0, atomic_read(&self->hsk.buffer_pool->refs[0]));
	EXPECT_EQ(0, atomic_read(&self->hsk.buffer_pool->refs[1]));
	EXPECT_EQ(0, self->recvmsg_args.num_bpages);
}
TEST_F(homa_plumbing, homa_recvmsg__error_in_release_buffers)
{
	self->recvmsg_args.num_bpages = 1;
	self->recvmsg_args.bpage_offsets[0] =
			self->hsk.buffer_pool->num_bpages << HOMA_BPAGE_SHIFT;

	EXPECT_EQ(EINVAL, -homa_recvmsg(&self->hsk.inet.sk, &self->recvmsg_hdr,
			0, MSG_DONTWAIT, &self->recvmsg_hdr.msg_namelen));
	EXPECT_STREQ("error while releasing buffer pages",
		     self->hsk.error_msg);
	EXPECT_EQ(0, self->recvmsg_args.num_bpages);
}
TEST_F(homa_plumbing, homa_recvmsg__private_rpc_doesnt_exist)
{
	self->recvmsg_args.id = 99;

	EXPECT_EQ(EINVAL, -homa_recvmsg(&self->hsk.inet.sk, &self->recvmsg_hdr,
			0, 0, &self->recvmsg_hdr.msg_namelen));
	EXPECT_STREQ("invalid RPC id passed to recvmsg",
		     self->hsk.error_msg);
}
TEST_F(homa_plumbing, homa_recvmsg__error_from_homa_wait_private)
{
	struct homa_rpc *crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING,
			self->client_ip, self->server_ip, self->server_port,
			self->client_id, 100, 2000);

	EXPECT_NE(NULL, crpc);
	set_bit(RPC_PRIVATE, &crpc->flags);

	self->recvmsg_args.id = crpc->id;

	EXPECT_EQ(EAGAIN, -homa_recvmsg(&self->hsk.inet.sk, &self->recvmsg_hdr,
			0, MSG_DONTWAIT, &self->recvmsg_hdr.msg_namelen));
	EXPECT_STREQ("error while waiting for private RPC to complete",
		     self->hsk.error_msg);
	EXPECT_EQ(0, self->recvmsg_args.id);
	EXPECT_EQ(1, unit_list_length(&self->hsk.active_rpcs));
}
TEST_F(homa_plumbing, homa_recvmsg__private_rpc_has_error)
{
	struct homa_rpc *crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING,
			self->client_ip, self->server_ip, self->server_port,
			self->client_id, 100, 2000);

	EXPECT_NE(NULL, crpc);
	set_bit(RPC_PRIVATE, &crpc->flags);
	crpc->error = -ETIMEDOUT;

	self->recvmsg_args.id = crpc->id;

	EXPECT_EQ(ETIMEDOUT, -homa_recvmsg(&self->hsk.inet.sk, &self->recvmsg_hdr,
			0, MSG_DONTWAIT, &self->recvmsg_hdr.msg_namelen));
	EXPECT_STREQ("RPC failed", self->hsk.error_msg);
	EXPECT_EQ(self->client_id, self->recvmsg_args.id);
	EXPECT_EQ(0, unit_list_length(&self->hsk.active_rpcs));
}
TEST_F(homa_plumbing, homa_recvmsg__error_from_homa_wait_shared)
{
	EXPECT_EQ(EAGAIN, -homa_recvmsg(&self->hsk.inet.sk, &self->recvmsg_hdr,
			0, MSG_DONTWAIT, &self->recvmsg_hdr.msg_namelen));
	EXPECT_STREQ("error while waiting for shared RPC to complete",
		     self->hsk.error_msg);
}
TEST_F(homa_plumbing, homa_recvmsg__MSG_DONT_WAIT)
{
	struct homa_rpc *crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING,
			self->client_ip, self->server_ip, self->server_port,
			self->client_id, 100, 2000);

	EXPECT_NE(NULL, crpc);

	EXPECT_EQ(EAGAIN, -homa_recvmsg(&self->hsk.inet.sk,
			&self->recvmsg_hdr, 0, MSG_DONTWAIT,
			&self->recvmsg_hdr.msg_namelen));
	EXPECT_STREQ("error while waiting for shared RPC to complete",
		     self->hsk.error_msg);
}
TEST_F(homa_plumbing, homa_recvmsg__normal_completion_ipv4)
{
	char zeros[sizeof(self->addr.in4.sin_zero)] = {};
	struct homa_rpc *crpc1, *crpc2;
	u32 pages[2];

	// Make sure the test uses IPv4.
	mock_ipv6 = false;
	unit_sock_destroy(&self->hsk);
	mock_sock_init(&self->hsk, self->hnet, 0);

	crpc1 = unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
			       self->server_ip, self->server_port,
			       self->client_id, 20000, 1600);
	EXPECT_NE(NULL, crpc1);
	EXPECT_EQ(0, -homa_pool_get_pages(crpc1, 2, pages));

	crpc2 = unit_client_rpc(&self->hsk, UNIT_RCVD_MSG, self->client_ip,
			self->server_ip, self->server_port, self->client_id,
			100, 2000);
	EXPECT_NE(NULL, crpc2);
	EXPECT_EQ(2, unit_list_length(&self->hsk.active_rpcs));
	crpc2->completion_cookie = 44444;
	memset(&self->addr, 0xff, sizeof(self->addr));

	EXPECT_EQ(2000, homa_recvmsg(&self->hsk.inet.sk, &self->recvmsg_hdr,
			0, 0, &self->recvmsg_hdr.msg_namelen));
	EXPECT_EQ(self->client_id, self->recvmsg_args.id);
	EXPECT_EQ(44444, self->recvmsg_args.completion_cookie);
	EXPECT_EQ(AF_INET, self->addr.in4.sin_family);
	EXPECT_STREQ("1.2.3.4", homa_print_ipv4_addr(
			self->addr.in4.sin_addr.s_addr));
	EXPECT_EQ(0, memcmp(self->addr.in4.sin_zero, zeros, sizeof(zeros)));
	EXPECT_EQ(sizeof(struct sockaddr_in),
			self->recvmsg_hdr.msg_namelen);
	EXPECT_EQ(1, unit_list_length(&self->hsk.active_rpcs));
	EXPECT_EQ(1, self->recvmsg_args.num_bpages);
	EXPECT_EQ(2*HOMA_BPAGE_SIZE, self->recvmsg_args.bpage_offsets[0]);

	pages[0] *= HOMA_BPAGE_SIZE;
	pages[1] *= HOMA_BPAGE_SIZE;
	homa_pool_free_bufs(self->hsk.buffer_pool, 2, pages);
}
TEST_F(homa_plumbing, homa_recvmsg__normal_completion_ipv6)
{
	struct in6_addr server_ip6;
	struct homa_rpc *crpc;

	// Make sure the test uses IPv6.
	mock_ipv6 = true;
	unit_sock_destroy(&self->hsk);
	mock_sock_init(&self->hsk, self->hnet, 0);
	server_ip6 = unit_get_in_addr("1::3:5:7");

	crpc = unit_client_rpc(&self->hsk, UNIT_RCVD_MSG, self->client_ip,
			&server_ip6, self->server_port, self->client_id,
			100, 2000);
	EXPECT_NE(NULL, crpc);
	EXPECT_EQ(1, unit_list_length(&self->hsk.active_rpcs));
	crpc->completion_cookie = 44444;
	memset(&self->addr, 0xff, sizeof(self->addr));

	EXPECT_EQ(2000, homa_recvmsg(&self->hsk.inet.sk, &self->recvmsg_hdr,
			0, 0, &self->recvmsg_hdr.msg_namelen));
	EXPECT_EQ(self->client_id, self->recvmsg_args.id);
	EXPECT_EQ(44444, self->recvmsg_args.completion_cookie);
	EXPECT_EQ(AF_INET6, self->addr.in6.sin6_family);
	EXPECT_STREQ("[1::3:5:7]", homa_print_ipv6_addr(
			&self->addr.in6.sin6_addr));
	EXPECT_EQ(0, self->addr.in6.sin6_flowinfo);
	EXPECT_EQ(0, self->addr.in6.sin6_scope_id);
	EXPECT_EQ(sizeof(struct sockaddr_in6),
			self->recvmsg_hdr.msg_namelen);
	EXPECT_EQ(0, unit_list_length(&self->hsk.active_rpcs));
	EXPECT_EQ(0, crpc->msgin.num_bpages);
}
TEST_F(homa_plumbing, homa_recvmsg__no_msg_name)
{
	struct homa_rpc *crpc;

	crpc = unit_client_rpc(&self->hsk, UNIT_RCVD_MSG, self->client_ip,
			self->server_ip, self->server_port, self->client_id,
			100, 2000);
	EXPECT_NE(NULL, crpc);

	self->recvmsg_hdr.msg_name = NULL;
	EXPECT_EQ(2000, homa_recvmsg(&self->hsk.inet.sk, &self->recvmsg_hdr,
			0, 0, &self->recvmsg_hdr.msg_namelen));
	EXPECT_EQ(self->client_id, self->recvmsg_args.id);
	EXPECT_EQ(0, self->recvmsg_hdr.msg_namelen);
}
TEST_F(homa_plumbing, homa_recvmsg__rpc_has_error)
{
	struct homa_rpc *crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING,
			self->client_ip, self->server_ip, self->server_port,
			self->client_id, 100, 2000);

	mock_set_ipv6(&self->hsk);
	EXPECT_NE(NULL, crpc);
	crpc->completion_cookie = 44444;
	homa_rpc_abort(crpc, -ETIMEDOUT);

	EXPECT_EQ(ETIMEDOUT, -homa_recvmsg(&self->hsk.inet.sk,
			&self->recvmsg_hdr, 0, 0,
			&self->recvmsg_hdr.msg_namelen));
	EXPECT_STREQ("RPC failed", self->hsk.error_msg);
	EXPECT_EQ(self->client_id, self->recvmsg_args.id);
	EXPECT_EQ(44444, self->recvmsg_args.completion_cookie);
	EXPECT_EQ(AF_INET6, self->addr.in6.sin6_family);
	EXPECT_STREQ("1.2.3.4", homa_print_ipv6_addr(
			&self->addr.in6.sin6_addr));
	EXPECT_EQ(0, unit_list_length(&self->hsk.active_rpcs));
	EXPECT_EQ(0, self->recvmsg_args.num_bpages);
}
TEST_F(homa_plumbing, homa_recvmsg__add_ack)
{
	struct homa_rpc *crpc = unit_client_rpc(&self->hsk, UNIT_RCVD_MSG,
			self->client_ip, self->server_ip, self->server_port,
			self->client_id, 100, 2000);
	struct homa_route *route;

	EXPECT_NE(NULL, crpc);
	EXPECT_EQ(1, unit_list_length(&self->hsk.active_rpcs));
	crpc->completion_cookie = 44444;

	route = crpc->route;
	EXPECT_EQ(2000, homa_recvmsg(&self->hsk.inet.sk, &self->recvmsg_hdr,
			0, 0, &self->recvmsg_hdr.msg_namelen));
	EXPECT_EQ(1, route->num_acks);
}
TEST_F(homa_plumbing, homa_recvmsg__server_normal_completion)
{
	struct homa_rpc *srpc = unit_server_rpc(&self->hsk, UNIT_RCVD_MSG,
			self->client_ip, self->server_ip, self->client_port,
			self->server_id, 100, 200);

	EXPECT_NE(NULL, srpc);
	EXPECT_EQ(100, homa_recvmsg(&self->hsk.inet.sk, &self->recvmsg_hdr,
			0, 0, &self->recvmsg_hdr.msg_namelen));
	EXPECT_EQ(self->server_id, self->recvmsg_args.id);
	EXPECT_EQ(RPC_IN_SERVICE, srpc->state);
	EXPECT_EQ(0, srpc->route->num_acks);
	EXPECT_EQ(1, unit_list_length(&self->hsk.active_rpcs));
}
TEST_F(homa_plumbing, homa_recvmsg__delete_server_rpc_after_error)
{
	struct homa_rpc *srpc = unit_server_rpc(&self->hsk, UNIT_RCVD_MSG,
			self->client_ip, self->server_ip, self->client_port,
			self->server_id, 100, 200);

	EXPECT_NE(NULL, srpc);
	srpc->error = -ENOMEM;

	EXPECT_EQ(ENOMEM, -homa_recvmsg(&self->hsk.inet.sk, &self->recvmsg_hdr,
			0, 0, &self->recvmsg_hdr.msg_namelen));
	EXPECT_EQ(self->server_id, self->recvmsg_args.id);
	EXPECT_EQ(RPC_DEAD, srpc->state);
	EXPECT_EQ(0, unit_list_length(&self->hsk.active_rpcs));
}
TEST_F(homa_plumbing, homa_recvmsg__reap_because_of_SOCK_NOSPACE)
{
	struct homa_rpc *crpc;

	/* Make the tx message long enough that it takes multiple reap
	 * passes (to ensure homa_rpc_reap was called with reap_all==true).
	 */
	crpc = unit_client_rpc(&self->hsk, UNIT_RCVD_MSG, self->client_ip,
			       self->server_ip, self->server_port,
			       self->client_id, 20000, 2000);

	EXPECT_NE(NULL, crpc);
	EXPECT_EQ(1, unit_list_length(&self->hsk.active_rpcs));
	EXPECT_TRUE(refcount_read(&self->hsk.sock.sk_wmem_alloc) > 20000);

	set_bit(HOMA_SOCK_NOSPACE, &self->hsk.flags);
	EXPECT_EQ(2000, homa_recvmsg(&self->hsk.inet.sk, &self->recvmsg_hdr,
			0, 0, &self->recvmsg_hdr.msg_namelen));
	EXPECT_EQ(1, refcount_read(&self->hsk.sock.sk_wmem_alloc));
	EXPECT_EQ(0, self->hsk.dead_frags);
	IF_NO_STRIP(EXPECT_EQ(1, homa_metrics_per_cpu()->reaper_calls));
}
TEST_F(homa_plumbing, homa_recvmsg__error_copying_out_args)
{
	struct homa_rpc *crpc = unit_client_rpc(&self->hsk, UNIT_RCVD_MSG,
			self->client_ip, self->server_ip, self->server_port,
			self->client_id, 100, 2000);

	EXPECT_NE(NULL, crpc);
	mock_check_bpool_leaks = false;
	EXPECT_EQ(1, unit_list_length(&self->hsk.active_rpcs));
	mock_copy_to_user_errors = 1;

	EXPECT_EQ(EFAULT, -homa_recvmsg(&self->hsk.inet.sk, &self->recvmsg_hdr,
			0, 0, &self->recvmsg_hdr.msg_namelen));
	EXPECT_STREQ("couldn't update homa_recvmsg_args argument to recvmsg: read-only?",
		     self->hsk.error_msg);
	EXPECT_EQ(0, self->recvmsg_args.id);
	EXPECT_EQ(0, unit_list_length(&self->hsk.active_rpcs));
}
TEST_F(homa_plumbing, homa_recvmsg__copy_back_args_even_after_error)
{
	struct homa_rpc *crpc;

	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
			       self->server_ip, self->server_port,
			       self->client_id, 20000, 1600);
	EXPECT_NE(NULL, crpc);

	EXPECT_EQ(0, -homa_pool_get_pages(crpc, 2,
					  self->recvmsg_args.bpage_offsets));
	EXPECT_EQ(1, atomic_read(&self->hsk.buffer_pool->refs[0]));
	EXPECT_EQ(1, atomic_read(&self->hsk.buffer_pool->refs[1]));
	self->recvmsg_args.num_bpages = 2;
	self->recvmsg_args.bpage_offsets[0] = 0;
	self->recvmsg_args.bpage_offsets[1] = HOMA_BPAGE_SIZE;

	EXPECT_EQ(EAGAIN, -homa_recvmsg(&self->hsk.inet.sk, &self->recvmsg_hdr,
			0, MSG_DONTWAIT, &self->recvmsg_hdr.msg_namelen));
	EXPECT_EQ(0, self->recvmsg_args.num_bpages);
}

TEST_F(homa_plumbing, homa_softirq__basics)
{
	struct sk_buff *skb;

	skb = mock_skb_alloc(self->client_ip, self->server_ip,
			     &self->data.common, 1400, 1400);
	homa_softirq(skb);
	EXPECT_EQ(1, unit_list_length(&self->hsk.active_rpcs));
}
TEST_F(homa_plumbing, homa_softirq__remove_extra_headers)
{
	struct sk_buff *skb;

	skb = mock_skb_alloc(self->client_ip, self->server_ip,
			     &self->data.common, 1400, 1400);
	__skb_push(skb, 10);
	homa_softirq(skb);
	EXPECT_EQ(1, unit_list_length(&self->hsk.active_rpcs));
}
TEST_F(homa_plumbing, homa_softirq__homa_make_header_avl_fails)
{
	struct sk_buff *skb;

	skb = mock_skb_alloc(self->client_ip, self->server_ip,
			     &self->data.common, 1400, 1400);
	skb->data_len = skb->len - 20;
	homa_softirq(skb);
	EXPECT_STREQ("pskb discard", unit_log_get());
}
TEST_F(homa_plumbing, homa_softirq__process_short_messages_first)
{
	struct sk_buff *skb, *skb2, *skb3, *skb4;

	self->data.common.sender_id = cpu_to_be64(2000);
	self->data.msg_length = htonl(2000);
	skb = mock_skb_alloc(self->client_ip, self->server_ip,
			     &self->data.common, 1400, 0);
	self->data.common.sender_id = cpu_to_be64(300);
	self->data.msg_length = htonl(300);
	skb2 = mock_skb_alloc(self->client_ip, self->server_ip,
			      &self->data.common, 300, 0);
	self->data.common.sender_id = cpu_to_be64(200);
	self->data.msg_length = htonl(1600);
	self->data.seg.offset = htonl(1400);
	skb3 = mock_skb_alloc(self->client_ip, self->server_ip,
			      &self->data.common, 200, 0);
	self->data.common.sender_id = cpu_to_be64(5000);
	self->data.msg_length = htonl(5000);
	self->data.seg.offset = 0;
	skb4 = mock_skb_alloc(self->client_ip, self->server_ip,
			      &self->data.common, 1400, 0);
	skb_shinfo(skb)->frag_list = skb2;
	skb2->next = skb3;
	skb3->next = skb4;
	skb4->next = NULL;
	homa_softirq(skb);
	unit_log_clear();
	unit_log_active_ids(&self->hsk);
	EXPECT_STREQ("301 2001 201 5001", unit_log_get());
}
TEST_F(homa_plumbing, homa_softirq__process_control_first)
{
	struct homa_common_hdr unknown = {
		.sport = htons(self->client_port),
		.dport = htons(self->server_port),
		.type = RPC_UNKNOWN,
		.sender_id = cpu_to_be64(self->client_id)
	};
	struct sk_buff *skb, *skb2;

	self->data.common.sender_id = cpu_to_be64(2000);
	self->data.msg_length = htonl(2000);
	skb = mock_skb_alloc(self->client_ip, self->server_ip,
			     &self->data.common, 1400, 0);
	skb2 = mock_skb_alloc(self->client_ip, self->server_ip,
			      &unknown, 0, 0);

	skb_shinfo(skb)->frag_list = skb2;
	skb2->next = NULL;
	unit_log_clear();
	homa_softirq(skb);
	EXPECT_SUBSTR("homa_softirq shortcut type 0x13", unit_log_get());
}
TEST_F(homa_plumbing, homa_softirq__nothing_to_reorder)
{
	struct sk_buff *skb, *skb2, *skb3;

	self->data.common.sender_id = cpu_to_be64(2000);
	self->data.msg_length = htonl(2000);
	skb = mock_skb_alloc(self->client_ip, self->server_ip,
			     &self->data.common, 1400, 0);
	self->data.common.sender_id = cpu_to_be64(3000);
	self->data.msg_length = htonl(3000);
	skb2 = mock_skb_alloc(self->client_ip, self->server_ip,
			      &self->data.common, 1400, 0);
	self->data.common.sender_id = cpu_to_be64(5000);
	self->data.msg_length = htonl(5000);
	skb3 = mock_skb_alloc(self->client_ip, self->server_ip,
			      &self->data.common, 1400, 0);
	skb_shinfo(skb)->frag_list = skb2;
	skb2->next = skb3;
	skb3->next = NULL;
	homa_softirq(skb);
	unit_log_clear();
	unit_log_active_ids(&self->hsk);
	EXPECT_STREQ("2001 3001 5001", unit_log_get());
}
TEST_F(homa_plumbing, homa_softirq__per_rpc_batching)
{
	struct sk_buff *skb, *tail;

	self->data.common.sender_id = cpu_to_be64(2000);
	self->data.msg_length = htonl(10000);
	skb = mock_skb_alloc(self->client_ip, self->server_ip,
			     &self->data.common, 1400, 0);
	tail = skb;

	self->data.common.sender_id = cpu_to_be64(2002);
	tail->next = mock_skb_alloc(self->client_ip, self->server_ip,
				    &self->data.common, 1400, 0);
	tail = tail->next;

	self->data.common.sender_id = cpu_to_be64(2004);
	tail->next = mock_skb_alloc(self->client_ip, self->server_ip,
				    &self->data.common, 1400, 0);
	tail = tail->next;

	self->data.common.sender_id = cpu_to_be64(2002);
	self->data.seg.offset = htonl(1400);
	tail->next = mock_skb_alloc(self->client_ip, self->server_ip,
				    &self->data.common, 1400, 0);
	tail = tail->next;

	self->data.common.sender_id = cpu_to_be64(2004);
	tail->next = mock_skb_alloc(self->client_ip, self->server_ip,
				    &self->data.common, 1400, 0);
	tail = tail->next;

	self->data.common.sender_id = cpu_to_be64(2002);
	self->data.seg.offset = htonl(4200);
	tail->next = mock_skb_alloc(self->client_ip, self->server_ip,
				    &self->data.common, 1400, 0);
	tail = tail->next;

	self->data.common.sender_id = cpu_to_be64(2002);
	self->data.seg.offset = htonl(2800);
	tail->next = mock_skb_alloc(self->client_ip, self->server_ip,
				    &self->data.common, 1400, 0);
	tail = tail->next;

	self->data.common.sender_id = cpu_to_be64(2004);
	self->data.seg.offset = htonl(5600);
	tail->next = mock_skb_alloc(self->client_ip, self->server_ip,
				    &self->data.common, 1400, 0);
	tail = tail->next;

	self->data.common.sender_id = cpu_to_be64(2002);
	self->data.seg.offset = htonl(7000);
	tail->next = mock_skb_alloc(self->client_ip, self->server_ip,
				    &self->data.common, 1400, 0);
	tail = tail->next;

	skb_shinfo(skb)->frag_list = skb->next;
	skb->next = NULL;
	unit_log_clear();
	homa_softirq(skb);
	EXPECT_STREQ("homa_softirq id 2001, offsets 0; "
			"sk->sk_data_ready invoked; "
			"homa_softirq id 2003, offsets 0 1400 4200 2800 7000; "
			"sk->sk_data_ready invoked; "
			"homa_softirq id 2005, offsets 0 1400 5600; "
			"sk->sk_data_ready invoked",
			unit_log_get());
}

TEST_F(homa_plumbing, homa_err_handler_v4__port_unreachable)
{
	struct homa_rpc *crpc;
	struct icmphdr *icmph;
	struct sk_buff *icmp, *failed;

	mock_ipv6 = false;
	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
			       self->server_ip, self->server_port,
			       self->client_id, 100, 100);
	ASSERT_NE(NULL, crpc);

	failed = mock_skb_alloc(self->server_ip, self->client_ip,
				&self->data.common, 100, 0);
	ip_hdr(failed)->daddr = ipv6_to_ipv4(self->server_ip[0]);

	icmp = mock_raw_skb(self->server_ip, self->client_ip, IPPROTO_ICMP,
			    1000);
	icmph = skb_put(icmp, sizeof *icmph);
	icmph->type = ICMP_DEST_UNREACH;
	icmph->code = ICMP_PORT_UNREACH;
	icmp->data = skb_tail_pointer(icmp);
	memcpy(skb_put(icmp, failed->len), failed->head, failed->len);

	EXPECT_EQ(0, homa_err_handler_v4(icmp, 111));
	EXPECT_EQ(ENOTCONN, -crpc->error);

	kfree_skb(icmp);
	kfree_skb(failed);
}
TEST_F(homa_plumbing, homa_err_handler_v4__host_unreachable)
{
	struct homa_rpc *crpc;
	struct icmphdr *icmph;
	struct sk_buff *icmp, *failed;

	mock_ipv6 = false;
	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
			       self->server_ip, self->server_port,
			       self->client_id, 100, 100);
	ASSERT_NE(NULL, crpc);

	failed = mock_skb_alloc(self->server_ip, self->client_ip,
				&self->data.common, 100, 0);
	ip_hdr(failed)->daddr = ipv6_to_ipv4(self->server_ip[0]);

	icmp = mock_raw_skb(self->server_ip, self->client_ip, IPPROTO_ICMP,
			    1000);
	icmph = skb_put(icmp, sizeof *icmph);
	icmph->type = ICMP_DEST_UNREACH;
	icmph->code = ICMP_HOST_UNKNOWN;
	icmp->data = skb_tail_pointer(icmp);
	memcpy(skb_put(icmp, failed->len), failed->head, failed->len);

	EXPECT_EQ(0, homa_err_handler_v4(icmp, 111));
	EXPECT_EQ(EHOSTUNREACH, -crpc->error);

	kfree_skb(icmp);
	kfree_skb(failed);
}

TEST_F(homa_plumbing, homa_err_handler_v6__port_unreachable)
{
	struct homa_rpc *crpc;
	struct sk_buff *icmp, *failed;

	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
			       self->server_ip, self->server_port,
			       self->client_id, 100, 100);
	ASSERT_NE(NULL, crpc);

	failed = mock_skb_alloc(self->server_ip, self->client_ip,
				&self->data.common, 100, 0);
	ipv6_hdr(failed)->daddr = self->server_ip[0];

	icmp = mock_raw_skb(self->server_ip, self->client_ip, IPPROTO_ICMP,
			    1000);
	memcpy(skb_put(icmp, failed->len), skb_network_header(failed),
	       failed->len);

	EXPECT_EQ(0, homa_err_handler_v6(icmp, NULL, ICMPV6_DEST_UNREACH,
					 ICMPV6_PORT_UNREACH, 40, 111));
	EXPECT_EQ(ENOTCONN, -crpc->error);

	kfree_skb(icmp);
	kfree_skb(failed);
}
TEST_F(homa_plumbing, homa_err_handler_v6__protocol_not_supported)
{
	struct homa_rpc *crpc;
	struct sk_buff *icmp, *failed;

	crpc = unit_client_rpc(&self->hsk, UNIT_OUTGOING, self->client_ip,
			       self->server_ip, self->server_port,
			       self->client_id, 100, 100);
	ASSERT_NE(NULL, crpc);

	failed = mock_skb_alloc(self->server_ip, self->client_ip,
				&self->data.common, 100, 0);
	ipv6_hdr(failed)->daddr = self->server_ip[0];

	icmp = mock_raw_skb(self->server_ip, self->client_ip, IPPROTO_ICMP,
			    1000);
	memcpy(skb_put(icmp, failed->len), skb_network_header(failed),
	       failed->len);

	EXPECT_EQ(0, homa_err_handler_v6(icmp, NULL, ICMPV6_PARAMPROB,
					 ICMPV6_UNK_NEXTHDR, 40, 111));
	EXPECT_EQ(EPROTONOSUPPORT, -crpc->error);

	kfree_skb(icmp);
	kfree_skb(failed);
}

TEST_F(homa_plumbing, homa_poll__no_tx_buffer_space)
{
	struct socket sock = {.sk = &self->hsk.sock};

	self->hsk.sock.sk_sndbuf = 0;
	sock_set_flag(&self->hsk.sock, SOCK_FASYNC);
	EXPECT_EQ(0, homa_poll(NULL, &sock, NULL));
	EXPECT_EQ(1, test_bit(HOMA_SOCK_NOSPACE, &self->hsk.flags));
	EXPECT_EQ(1, test_bit(SOCKWQ_ASYNC_NOSPACE,
			      &self->hsk.sock.sk_wq_raw->flags));
}
TEST_F(homa_plumbing, homa_poll__not_readable)
{
	struct socket sock = {.sk = &self->hsk.sock};

	EXPECT_EQ(POLLOUT | POLLWRNORM, homa_poll(NULL, &sock, NULL));
}
TEST_F(homa_plumbing, homa_poll__socket_shutdown)
{
	struct socket sock = {.sk = &self->hsk.sock};

	unit_sock_destroy(&self->hsk);
	EXPECT_EQ(POLLIN | POLLRDNORM | POLLRDHUP | POLLHUP | POLLOUT |
		  POLLWRNORM, homa_poll(NULL, &sock, NULL));
}
TEST_F(homa_plumbing, homa_poll__socket_readable)
{
	struct socket sock = {.sk = &self->hsk.sock};

	unit_client_rpc(&self->hsk, UNIT_RCVD_MSG, self->client_ip,
			       self->server_ip, self->server_port,
			       self->client_id, 100, 100);
	EXPECT_EQ(POLLIN | POLLRDNORM | POLLOUT | POLLWRNORM,
		  homa_poll(NULL, &sock, NULL));
}

#ifndef __STRIP__ /* See strip.py */
TEST_F(homa_plumbing, homa_dointvec__clamp_values)
{
	unit_sysctl(homa_dointvec, homa_ctl_table, "accept_bits", 10);
	EXPECT_EQ(10, self->homa.accept_bits);
	unit_sysctl(homa_dointvec, homa_ctl_table, "accept_bits", -100);
	EXPECT_EQ(0, self->homa.accept_bits);

	unit_sysctl(homa_dointvec, homa_ctl_table, "bpage_lease_usecs", 10);
	EXPECT_EQ(10, self->homa.bpage_lease_usecs);
	unit_sysctl(homa_dointvec, homa_ctl_table, "bpage_lease_usecs", -100);
	EXPECT_EQ(0, self->homa.bpage_lease_usecs);

	unit_sysctl(homa_dointvec, homa_ctl_table, "dead_frags_limit", 10);
	EXPECT_EQ(10, self->homa.dead_frags_limit);
	unit_sysctl(homa_dointvec, homa_ctl_table, "dead_frags_limit", -100);
	EXPECT_EQ(0, self->homa.dead_frags_limit);

	unit_sysctl(homa_dointvec, homa_ctl_table, "drop_bits", 10);
	EXPECT_EQ(10, self->homa.drop_bits);
	unit_sysctl(homa_dointvec, homa_ctl_table, "drop_bits", -100);
	EXPECT_EQ(0, self->homa.drop_bits);

	unit_sysctl(homa_dointvec, homa_ctl_table, "link_mbps", 100);
	EXPECT_EQ(100, self->homa.link_mbps);
	unit_sysctl(homa_dointvec, homa_ctl_table, "link_mbps", -100);
	EXPECT_EQ(1, self->homa.link_mbps);

	unit_sysctl(homa_dointvec, homa_ctl_table, "max_active_sched_tx", 10);
	EXPECT_EQ(10, self->homa.max_active_sched_tx);
	unit_sysctl(homa_dointvec, homa_ctl_table, "max_active_sched_tx",
		    -100);
	EXPECT_EQ(1, self->homa.max_active_sched_tx);

	unit_sysctl(homa_dointvec, homa_ctl_table, "max_dead_frags", 10);
	EXPECT_EQ(10, self->homa.max_dead_frags);
	unit_sysctl(homa_dointvec, homa_ctl_table, "max_dead_frags", -100);
	EXPECT_EQ(0, self->homa.max_dead_frags);

	unit_sysctl(homa_dointvec, homa_ctl_table, "max_gro_skbs", 10);
	EXPECT_EQ(10, self->homa.max_gro_skbs);
	unit_sysctl(homa_dointvec, homa_ctl_table, "max_gro_skbs", -100);
	EXPECT_EQ(1, self->homa.max_gro_skbs);

	unit_sysctl(homa_dointvec, homa_ctl_table, "max_gro_skbs", 10);
	EXPECT_EQ(10, self->homa.max_gro_skbs);
	unit_sysctl(homa_dointvec, homa_ctl_table, "max_gro_skbs", -100);
	EXPECT_EQ(1, self->homa.max_gro_skbs);

	unit_sysctl(homa_dointvec, homa_ctl_table, "num_priorities", 10);
	EXPECT_EQ(8, self->homa.num_priorities);
	unit_sysctl(homa_dointvec, homa_ctl_table, "num_priorities", -100);
	EXPECT_EQ(1, self->homa.num_priorities);

	unit_sysctl(homa_dointvec, homa_ctl_table, "poll_usecs", 10);
	EXPECT_EQ(10, self->homa.poll_usecs);
	unit_sysctl(homa_dointvec, homa_ctl_table, "poll_usecs", -100);
	EXPECT_EQ(0, self->homa.poll_usecs);

	unit_sysctl(homa_dointvec, homa_ctl_table, "resend_interval", 10);
	EXPECT_EQ(10, self->homa.resend_interval);
	unit_sysctl(homa_dointvec, homa_ctl_table, "resend_interval", -100);
	EXPECT_EQ(1, self->homa.resend_interval);

	unit_sysctl(homa_dointvec, homa_ctl_table, "tx_page_frees_per_sec", 10);
	EXPECT_EQ(10, self->homa.tx_page_frees_per_sec);
	unit_sysctl(homa_dointvec, homa_ctl_table, "tx_page_frees_per_sec", -100);
	EXPECT_EQ(1, self->homa.tx_page_frees_per_sec);

	unit_sysctl(homa_dointvec, homa_ctl_table, "tx_page_pool_min_kb", 10);
	EXPECT_EQ(10, self->homa.tx_page_pool_min_kb);
	unit_sysctl(homa_dointvec, homa_ctl_table, "tx_page_pool_min_kb", -100);
	EXPECT_EQ(0, self->homa.tx_page_pool_min_kb);

	unit_sysctl(homa_dointvec, homa_ctl_table, "unsched_bytes", 10);
	EXPECT_EQ(10, self->homa.unsched_bytes);
	unit_sysctl(homa_dointvec, homa_ctl_table, "unsched_bytes", -100);
	EXPECT_EQ(0, self->homa.unsched_bytes);

	unit_sysctl(homa_dointvec, homa_ctl_table, "wmem_max", 5000);
	EXPECT_EQ(5000, self->homa.wmem_max);
	unit_sysctl(homa_dointvec, homa_ctl_table, "wmem_max", 200);
	EXPECT_EQ(1000, self->homa.wmem_max);
}

TEST_F(homa_plumbing, homa_sysctl_priority_map)
{
	int i;

	for (i = 0; i < HOMA_MAX_PRIORITIES; i++)
		self->homa.priority_map[i] = i;

	/* First two calls: value is out of range. */
	EXPECT_EQ(EINVAL, -unit_sysctl(homa_sysctl_priority_map, homa_ctl_table,
				       "priority_map", 8));
	EXPECT_EQ(0, self->homa.priority_map[0]);
	EXPECT_EQ(1, self->homa.priority_map[1]);
	EXPECT_EQ(EINVAL, -unit_sysctl(homa_sysctl_priority_map, homa_ctl_table,
				       "priority_map", -1));
	EXPECT_EQ(0, self->homa.priority_map[0]);
	EXPECT_EQ(1, self->homa.priority_map[1]);

	/* Third call: value is in range. */
	EXPECT_EQ(0, unit_sysctl(homa_sysctl_priority_map, homa_ctl_table,
				 "priority_map", 7));
	EXPECT_EQ(7, self->homa.priority_map[0]);
}

TEST_F(homa_plumbing, homa_sysctl_softirq_cores__write_basics)
{
	struct homa_offload_core *offload_core;
	char buffer[100];
	size_t length;
	loff_t pos;

	strcpy(buffer, "2 3 4 5 1 2 3 4");
	length = strlen(buffer);
	pos = 0;
	EXPECT_EQ(0, homa_sysctl_softirq_cores(NULL, 1, buffer, &length, &pos));
	EXPECT_EQ(15, length);
	EXPECT_EQ(15, pos);
	offload_core = &per_cpu(homa_offload_core, 2);
	EXPECT_EQ(3, offload_core->gen3_softirq_cores[0]);
	EXPECT_EQ(4, offload_core->gen3_softirq_cores[1]);
	EXPECT_EQ(5, offload_core->gen3_softirq_cores[2]);
	offload_core = &per_cpu(homa_offload_core, 1);
	EXPECT_EQ(2, offload_core->gen3_softirq_cores[0]);
	EXPECT_EQ(3, offload_core->gen3_softirq_cores[1]);
	EXPECT_EQ(4, offload_core->gen3_softirq_cores[2]);
}
TEST_F(homa_plumbing, homa_sysctl_softirq_cores__nonzero_pos)
{
	char buffer[200];
	size_t length;
	loff_t pos;

	length = sizeof(buffer);
	buffer[0] = '\0';
	pos = 1;

	EXPECT_EQ(0, homa_sysctl_softirq_cores(NULL, 0, buffer, &length, &pos));
	EXPECT_EQ(0, length);
	EXPECT_EQ(1, pos);
}
TEST_F(homa_plumbing, homa_sysctl_softirq_cores__write_no_data)
{
	size_t length;
	char buffer[100];
	loff_t pos;

	strcpy(buffer, "     ");
	length = strlen(buffer);
	pos = 0;
	EXPECT_EQ(0, -homa_sysctl_softirq_cores(NULL, 1, buffer,
						     &length, &pos));
	EXPECT_EQ(5, length);
	EXPECT_EQ(5, pos);
}
TEST_F(homa_plumbing, homa_sysctl_softirq_cores__write_bad_core)
{
	size_t length;
	char buffer[100];
	loff_t pos;

	strcpy(buffer, "100 5 6 7");
	length = strlen(buffer);
	pos = 0;
	EXPECT_EQ(EINVAL, -homa_sysctl_softirq_cores(NULL, 1, buffer,
						     &length, &pos));
	EXPECT_EQ(4, length);
	EXPECT_EQ(4, pos);
}
TEST_F(homa_plumbing, homa_sysctl_softirq_cores__write_data_ends_in_middle_of_core)
{
	struct homa_offload_core *offload_core;
	char buffer[100];
	size_t length;
	loff_t pos;

	strcpy(buffer, "3 6");
	length = strlen(buffer);
	pos = 0;
	offload_core = &per_cpu(homa_offload_core, 3);
	memset(offload_core->gen3_softirq_cores, 0,
	       sizeof(offload_core->gen3_softirq_cores));
	EXPECT_EQ(0, homa_sysctl_softirq_cores(NULL, 1, buffer, &length, &pos));
	EXPECT_EQ(3, length);
	EXPECT_EQ(3, pos);
	EXPECT_EQ(6, offload_core->gen3_softirq_cores[0]);
	EXPECT_EQ(0, offload_core->gen3_softirq_cores[1]);
	EXPECT_EQ(0, offload_core->gen3_softirq_cores[2]);
}
TEST_F(homa_plumbing, homa_sysctl_softirq_cores__read_basics)
{
	struct homa_offload_core *offload_core;
	char buffer[200];
	size_t length;
	loff_t pos;

	nr_cpu_ids = 2;
	offload_core = &per_cpu(homa_offload_core, 0);
	offload_core->gen3_softirq_cores[0] = 6;
	offload_core->gen3_softirq_cores[1] = 7;
	offload_core->gen3_softirq_cores[2] = 8;
	offload_core = &per_cpu(homa_offload_core, 1);
	offload_core->gen3_softirq_cores[0] = 9;
	offload_core->gen3_softirq_cores[1] = 10;
	offload_core->gen3_softirq_cores[2] = 11;

	length = sizeof(buffer);
	buffer[0] = '\0';
	pos = 0;

	EXPECT_EQ(0, homa_sysctl_softirq_cores(NULL, 0, buffer, &length, &pos));
	EXPECT_STREQ("0 6 7 8 1 9 10 11\n", buffer);
	EXPECT_EQ(strlen(buffer), length);
	EXPECT_EQ(strlen(buffer), pos);
}
TEST_F(homa_plumbing, homa_sysctl_softirq_cores__read_out_of_space_in_buffer)
{
	struct homa_offload_core *offload_core;
	char buffer[200];
	size_t length;
	loff_t pos;

	nr_cpu_ids = 2;
	offload_core = &per_cpu(homa_offload_core, 0);
	offload_core->gen3_softirq_cores[0] = 6;
	offload_core->gen3_softirq_cores[1] = 7;
	offload_core->gen3_softirq_cores[2] = 8;
	offload_core = &per_cpu(homa_offload_core, 1);
	offload_core->gen3_softirq_cores[0] = 10;
	offload_core->gen3_softirq_cores[1] = 11;
	offload_core->gen3_softirq_cores[2] = 12;

	length = 10;
	buffer[0] = '\0';
	pos = 0;

	EXPECT_EQ(0, homa_sysctl_softirq_cores(NULL, 0, buffer, &length, &pos));
	EXPECT_STREQ("0 6 7 8 1", buffer);
	EXPECT_EQ(strlen(buffer), length);
	EXPECT_EQ(strlen(buffer), pos);
}
TEST_F(homa_plumbing, homa_sysctl_softirq_cores__read_tiny_buffer)
{
	/* proc_sys_call_handler allocates count+1 bytes and passes
	 * *lenp = count; emulate read(fd, buf, 1).
	 */
	char *buffer = kmalloc(2, GFP_KERNEL);
	size_t length = 1;
	loff_t pos = 0;

	EXPECT_EQ(0, homa_sysctl_softirq_cores(NULL, 0, buffer, &length,
					       &pos));
	EXPECT_EQ(0, length);
	kfree(buffer);
}
#endif /* See strip.py */

TEST_F(homa_plumbing, homa_make_header_avl__cant_pull_header)
{
	struct sk_buff *skb;

	skb = mock_skb_alloc(self->client_ip, self->server_ip,
			     &self->data.common, 1400, 1400);
	skb->data_len = skb->len - 20;
	EXPECT_FALSE(homa_make_header_avl(skb));
	EXPECT_STREQ("pskb discard", unit_log_get());
	kfree_skb(skb);
}
TEST_F(homa_plumbing, homa_make_header_avl__packet_too_short_for_common_header)
{
	struct sk_buff *skb;
	struct homa_ack_hdr h;

	h.common.type = BUSY;
	skb = mock_skb_alloc(self->client_ip, self->server_ip, &h.common, 0, 0);
	skb->len = sizeof(struct homa_common_hdr) - 1;
	EXPECT_FALSE(homa_make_header_avl(skb));
#ifndef __STRIP__ /* See strip.py */
	EXPECT_EQ(1, homa_metrics_per_cpu()->malformed_packets);
#endif /* See strip.py */
	kfree_skb(skb);
}
TEST_F(homa_plumbing, homa_make_header_avl__packet_too_short_for_specific_header)
{
	struct sk_buff *skb;
	struct homa_ack_hdr h;

	h.common.type = ACK;
	skb = mock_skb_alloc(self->client_ip, self->server_ip, &h.common, 0, 0);
	skb->len = sizeof(struct homa_ack_hdr) - 1;
	EXPECT_FALSE(homa_make_header_avl(skb));
#ifndef __STRIP__ /* See strip.py */
	EXPECT_EQ(1, homa_metrics_per_cpu()->malformed_packets);
#endif /* See strip.py */
	kfree_skb(skb);
}
TEST_F(homa_plumbing, homa_make_header_avl__bogus_packet_type)
{
	struct sk_buff *skb;

	self->data.common.type = MAX_OP + 1;
	skb = mock_skb_alloc(self->client_ip, self->server_ip,
			     &self->data.common, 1400, 1400);
	EXPECT_FALSE(homa_make_header_avl(skb));
#ifndef __STRIP__ /* See strip.py */
	EXPECT_EQ(1, homa_metrics_per_cpu()->malformed_packets);
#endif /* See strip.py */
	kfree_skb(skb);
}
TEST_F(homa_plumbing, homa_make_header_avl__success)
{
	struct sk_buff *skb;

	skb = mock_skb_alloc(self->client_ip, self->server_ip,
			     &self->data.common, 1400, 1400);
	EXPECT_TRUE(homa_make_header_avl(skb));
#ifndef __STRIP__ /* See strip.py */
	EXPECT_EQ(0, homa_metrics_per_cpu()->malformed_packets);
#endif /* See strip.py */
	kfree_skb(skb);
}
