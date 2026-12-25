// SPDX-License-Identifier: BSD-2-Clause OR GPL-2.0+

#include "homa_impl.h"
#include "homa_peer.h"
#include "homa_sock.h"
#include "homa_udp_tunnel.h"
#define KSELFTEST_NOT_MAIN 1
#include "kselftest_harness.h"
#include "ccutils.h"
#include "mock.h"
#include "utils.h"

#define n(x) htons(x)
#define N(x) htonl(x)

FIXTURE(homa_utils) {
	struct homa homa;
	struct homa_net *hnet;
	struct homa_sock hsk;
};
FIXTURE_SETUP(homa_utils)
{
	homa_init(&self->homa);
	self->hnet = mock_hnet(0, &self->homa);
	mock_sock_init(&self->hsk, self->hnet, 0);
	unit_log_clear();
}
FIXTURE_TEARDOWN(homa_utils)
{
	homa_net_destroy(self->hnet);
	homa_destroy(&self->homa);
	unit_teardown();
}

#ifndef __STRIP__ /* See strip.py */
/**
 * set_cutoffs() - A convenience method to allow all of the values in
 * homa->unsched_cutoffs to be set concisely.
 * @homa:   Contains the unsched_cutoffs to be modified.
 * @c0:     New value for homa->unsched_cutoffs[0]
 * @c1:     New value for homa->unsched_cutoffs[1]
 * @c2:     New value for homa->unsched_cutoffs[2]
 * @c3:     New value for homa->unsched_cutoffs[3]
 * @c4:     New value for homa->unsched_cutoffs[4]
 * @c5:     New value for homa->unsched_cutoffs[5]
 * @c6:     New value for homa->unsched_cutoffs[6]
 * @c7:     New value for homa->unsched_cutoffs[7]
 */
static void set_cutoffs(struct homa *homa, int c0, int c1, int c2,
		int c3, int c4, int c5, int c6, int c7)
{
	homa->unsched_cutoffs[0] = c0;
	homa->unsched_cutoffs[1] = c1;
	homa->unsched_cutoffs[2] = c2;
	homa->unsched_cutoffs[3] = c3;
	homa->unsched_cutoffs[4] = c4;
	homa->unsched_cutoffs[5] = c5;
	homa->unsched_cutoffs[6] = c6;
	homa->unsched_cutoffs[7] = c7;
}

TEST_F(homa_utils, homa_init__grant_alloc_failure)
{
	struct homa homa2;

	mock_kmalloc_errors = 2;
	unit_log_clear();
	EXPECT_EQ(ENOMEM, -homa_init(&homa2));
	EXPECT_EQ(NULL, homa2.grant);
}
#endif /* See strip.py */
TEST_F(homa_utils, homa_init__peertab_alloc_failure)
{
	struct homa homa2;

#ifndef __STRIP__ /* See strip.py */
	mock_kmalloc_errors = 4;
#else /* See strip.py */
	mock_kmalloc_errors = 1;
#endif/* See strip.py */
	unit_log_clear();
	EXPECT_EQ(ENOMEM, -homa_init(&homa2));
	EXPECT_EQ(NULL, homa2.peertab);
}
TEST_F(homa_utils, homa_init__cant_allocate_socktab)
{
	struct homa homa2;

#ifndef __STRIP__ /* See strip.py */
	mock_kmalloc_errors = 0x20;
#else /* See strip.py */
	mock_kmalloc_errors = 8;
#endif/* See strip.py */
	unit_log_clear();
	EXPECT_EQ(ENOMEM, -homa_init(&homa2));
	EXPECT_EQ(NULL, homa2.socktab);
}
TEST_F(homa_utils, homa_init__cant_initialize_tx_pool)
{
	struct homa homa2;

#ifndef __STRIP__ /* See strip.py */
	mock_kmalloc_errors = 0x40;
#else /* See strip.py */
	mock_kmalloc_errors = 0x10;
#endif/* See strip.py */
	EXPECT_EQ(ENOMEM, -homa_init(&homa2));
	EXPECT_SUBSTR("Couldn't initialize homa_tx_pool (errno 12)",
		      mock_printk_output);
}

TEST_F(homa_utils, homa_destroy)
{
	struct homa homa2;

	homa_init(&homa2);
	homa_destroy(&homa2);
}

TEST_F(homa_utils, homa_net_init__basics)
{
	struct homa_net fresh;

	ASSERT_EQ(0, homa_net_init(&fresh, &self->homa, &mock_nets[1]));
	EXPECT_EQ(&self->homa, fresh.homa);
	EXPECT_EQ(HOMA_MIN_DEFAULT_PORT - 1, fresh.prev_default_port);
	EXPECT_NE(NULL, fresh.udp4);
	EXPECT_NE(NULL, fresh.udp6);
	homa_udp_destroy(&fresh);
}
TEST_F(homa_utils, homa_net_init__udp_init_fails)
{
	struct homa_net fresh;

	mock_udp_create_errors = 1;
	EXPECT_EQ(-EADDRINUSE, homa_net_init(&fresh, &self->homa,
					     &mock_nets[1]));
}

TEST_F(homa_utils, homa_net_destroy__delete_sockets)
{
	struct homa_sock hsk1, hsk2, hsk3;
	struct homa_net *hnet;

	hnet = mock_hnet(1, &self->homa);
	mock_sock_init(&hsk1, hnet, 100);
	mock_sock_init(&hsk2, hnet, 101);
	mock_sock_init(&hsk3, self->hnet, 100);

	homa_net_destroy(hnet);
	EXPECT_EQ(1, hsk1.shutdown);
	EXPECT_EQ(1, hsk2.shutdown);
	EXPECT_EQ(0, hsk3.shutdown);

	mock_sock_release(&hsk1.sock);
	mock_sock_release(&hsk2.sock);
	unit_sock_destroy(&hsk3);
}
TEST_F(homa_utils, homa_net_destroy__release_udp_sockets)
{
	struct homa_net *hnet = mock_hnet(1, &self->homa);

	/* Confirm only that homa_net_destroy delegates to the UDP
	 * release path; homa_udp_destroy__basics in
	 * unit_homa_udp_tunnel.c verifies the full release behavior.
	 */
	mock_log_udp = 1;
	unit_log_clear();
	homa_net_destroy(hnet);
	EXPECT_SUBSTR("udp_tunnel_sock_release", unit_log_get());
}
TEST_F(homa_utils, homa_net_destroy__delete_peers)
{
	struct homa_route *route;
	struct homa_net *hnet;
	struct homa_sock hsk2;
	struct in6_addr addr;

	hnet = mock_hnet(1, &self->homa);
	mock_sock_init(&hsk2, hnet, 44);

	addr = unit_get_in_addr("1.2.3.4");
	route = homa_route_get(&hsk2, &addr);
	homa_route_release(route);
	route = homa_route_get(&self->hsk, &addr);
	homa_route_release(route);
	addr = unit_get_in_addr("1.2.3.5");
	route = homa_route_get(&hsk2, &addr);
	homa_route_release(route);
	EXPECT_EQ(3, unit_count_routes(&self->homa));

	homa_net_destroy(hnet);
	EXPECT_EQ(1, unit_count_routes(&self->homa));
	mock_sock_release(&hsk2.sock);
}

#ifndef __STRIP__ /* See strip.py */
TEST_F(homa_utils, homa_print_ipv4_addr)
{
	struct in6_addr test_addr1 = unit_get_in_addr("192.168.0.1");
	struct in6_addr test_addr2 = unit_get_in_addr("1.2.3.4");
	struct in6_addr test_addr3 = unit_get_in_addr("5.6.7.8");
	char *p1, *p2;
	int i;

	p1 = homa_print_ipv6_addr(&test_addr1);
	p2 = homa_print_ipv6_addr(&test_addr2);
	EXPECT_STREQ("192.168.0.1", p1);
	EXPECT_STREQ("1.2.3.4", p2);

	/* Make sure buffers eventually did reused. */
	for (i = 0; i < 20; i++)
		homa_print_ipv6_addr(&test_addr3);
	EXPECT_STREQ("5.6.7.8", p1);
}

TEST_F(homa_utils, homa_snprintf)
{
	char buffer[50];
	int used = 0;

	used = homa_snprintf(buffer, sizeof(buffer), used,
			"Test message with values: %d and %d", 100, 1000);
	EXPECT_EQ(38, used);
	EXPECT_STREQ("Test message with values: 100 and 1000", buffer);

	used = homa_snprintf(buffer, sizeof(buffer), used,
			"; plus: %d", 123456);
	EXPECT_EQ(49, used);
	EXPECT_STREQ("Test message with values: 100 and 1000; plus: 123",
			buffer);

	used = homa_snprintf(buffer, sizeof(buffer), used,
			"more text, none of which fits");
	EXPECT_EQ(49, used);
	EXPECT_STREQ("Test message with values: 100 and 1000; plus: 123",
			buffer);
}
#endif /* See strip.py */

#ifndef __STRIP__ /* See strip.py */
TEST_F(homa_utils, homa_prios_changed__basics)
{
	set_cutoffs(&self->homa, 90, 80, HOMA_MAX_MESSAGE_LENGTH*2, 60, 50,
			40, 30, 0);
	self->homa.num_priorities = 6;
	homa_prios_changed(&self->homa);
	EXPECT_EQ(0, self->homa.unsched_cutoffs[6]);
	EXPECT_EQ(40, self->homa.unsched_cutoffs[5]);
	EXPECT_EQ(60, self->homa.unsched_cutoffs[3]);
	EXPECT_EQ(HOMA_MAX_MESSAGE_LENGTH*2, self->homa.unsched_cutoffs[2]);
	EXPECT_EQ(80, self->homa.unsched_cutoffs[1]);
	EXPECT_EQ(INT_MAX, self->homa.unsched_cutoffs[0]);
	EXPECT_EQ(1, self->homa.max_sched_prio);
	EXPECT_EQ(1, self->homa.cutoff_version);
}
TEST_F(homa_utils, homa_prios_changed__nonpositive_priority_count)
{
	int values[] = {0, -1, INT_MIN};
	int i;

	for (i = 0; i < ARRAY_SIZE(values); i++) {
		self->homa.num_priorities = values[i];
		homa_prios_changed(&self->homa);
		EXPECT_EQ(1, self->homa.num_priorities);
		EXPECT_EQ(INT_MAX, self->homa.unsched_cutoffs[0]);
		EXPECT_EQ(0, self->homa.unsched_cutoffs[1]);
		EXPECT_EQ(0, self->homa.max_sched_prio);
	}
}
TEST_F(homa_utils, homa_prios_changed__num_priorities_too_large)
{
	self->homa.num_priorities = 100;
	homa_prios_changed(&self->homa);
	EXPECT_EQ(8, self->homa.num_priorities);
}

TEST_F(homa_utils, homa_prios_changed__share_lowest_priority)
{
	set_cutoffs(&self->homa, 90, 80, 70, 60, 50, 40, 30, 0);
	self->homa.num_priorities = 7;
	homa_prios_changed(&self->homa);
	EXPECT_EQ(30, self->homa.unsched_cutoffs[6]);
	EXPECT_EQ(80, self->homa.unsched_cutoffs[1]);
	EXPECT_EQ(0x7fffffff, self->homa.unsched_cutoffs[0]);
	EXPECT_EQ(0, self->homa.max_sched_prio);
}

TEST_F(homa_utils, homa_prios_changed__cutoff_version_wraps)
{
	self->homa.cutoff_version = 0xfffe;
	homa_prios_changed(&self->homa);
	EXPECT_EQ(0xffff, self->homa.cutoff_version);

	/* 0 is skipped: it means "no cutoffs received yet". */
	homa_prios_changed(&self->homa);
	EXPECT_EQ(1, self->homa.cutoff_version);
}
#endif /* See strip.py */

TEST_F(homa_utils, next_int_from_string__basics)
{
	char buffer[100];
	int value;
	char *p;

	strcpy(buffer, " 10 -4\t\n 6  ");
	p = buffer;

	EXPECT_EQ(0, -next_int_from_string(&p, &value));
	EXPECT_EQ(10, value);
	EXPECT_STREQ("-4\t\n 6  ", p);

	EXPECT_EQ(0, -next_int_from_string(&p, &value));
	EXPECT_EQ(-4, value);
	EXPECT_STREQ("\n 6  ", p);

	EXPECT_EQ(0, -next_int_from_string(&p, &value));
	EXPECT_EQ(6, value);
	EXPECT_STREQ(" ", p);

	EXPECT_EQ(ENOMSG, -next_int_from_string(&p, &value));
	EXPECT_EQ(NULL, p);
}
TEST_F(homa_utils, next_int_from_string__nothing_after_value)
{
	char buffer[100];
	int value;
	char *p;

	strcpy(buffer, "100");
	p = buffer;

	EXPECT_EQ(0, -next_int_from_string(&p, &value));
	EXPECT_EQ(100, value);
	EXPECT_EQ(NULL, p);
}
TEST_F(homa_utils, next_int_from_string__errors)
{
	char buffer[100];
	int value;
	char *p;

	strcpy(buffer, "gorp xyz");
	p = buffer;
	EXPECT_EQ(EINVAL, -next_int_from_string(&p, &value));
	EXPECT_STREQ("xyz", p);

	strcpy(buffer, "999999999999999999999  abc");
	p = buffer;
	EXPECT_EQ(ERANGE, -next_int_from_string(&p, &value));
	EXPECT_STREQ(" abc", p);
}
TEST_F(homa_utils, next_int_from_string__null_pointer)
{
	int value;
	char *p;

	p = NULL;

	EXPECT_EQ(ENOMSG, -next_int_from_string(&p, &value));
	EXPECT_EQ(NULL, p);
}
