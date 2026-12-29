/**
 * @file sipsess.c SIP Session regression testcode
 *
 * Copyright (C) 2010 Creytiv.com
 */
#include <string.h>
#include <re.h>
#include "test.h"


#define DEBUG_MODULE "test_sipsess"
#define DEBUG_LEVEL 5
#include <re_dbg.h>


typedef void (prack_func)(void *arg);


enum neg_state {
	INITIAL = 0,
	OFFER_RECEIVED,
	ANSWER_RECEIVED,
	EARLY_CONFIRMED
};


enum rel100_state {
	REL100_NONE = 0,
	REL100_SUPPORTED = 1,
	REL100_REQUIRE = 2
};


enum connect_action {
	CONN_PROGRESS = 1,
	CONN_PROGR_ANS = 2,
	CONN_PROGR_UPD = 4,
	CONN_ANSWER = 8,
	CONN_BUSY = 16
};


enum answer_action {
	ANSW_NONE   = 0,
	ANSW_CANCEL = 1,
};


enum offer_action {
	OFFER_NONE   = 0,
	OFFER_ANSW   = 1,
};


struct test {
	struct sip *sip;
	struct sipsess_sock *sock;
	struct sipsess *a;
	struct sipsess *b;
	struct tmr ans_tmr;
	struct tmr ack_tmr;
	bool estab_a;
	bool estab_b;
	bool answr_a;
	bool answr_b;
	bool progr_a;
	bool progr_b;
	bool offer_a;
	bool offer_b;
	bool ack_a;
	bool ack_b;
	enum rel100_mode rel100_a;
	enum rel100_mode rel100_b;
	enum neg_state sdp_state;
	enum rel100_state rel100_state_a;
	enum rel100_state rel100_state_b;
	enum connect_action conn_action;
	enum offer_action offer_action;
	enum answer_action answ_action;
	prack_func *prack_action;
	int progr_ret_code;
	int answ_ret_code;
	int ack_cnt;
	int prack_cnt;
	bool upd_a;
	bool upd_b;
	struct mbuf *desc;
	bool blind_transfer;
	bool redirect_early;
	bool redirected;
	bool redirect_closed;
	uint16_t altaddr_port;
	char close_reason[64];
	int err;
};


const char sdp_a[] = "v=0\r\n"
		     "o=alice 2890844526 2890844526 IN IP4 1.2.3.4\r\n"
		     "s=-\r\n"
		     "c=IN IP4 1.2.3.4\r\n"
		     "t=0 0\r\n"
		     "m=audio 49170 RTP/AVP 0 8 97\r\n"
		     "a=rtpmap:0 PCMU/8000\r\n"
		     "a=rtpmap:8 PCMA/8000\r\n"
		     "a=rtpmap:97 iLBC/8000\r\n"
		     "a=sendrecv\r\n"
		     "m=video 51372 RTP/AVP 31 32\r\n"
		     "a=rtpmap:31 H261/90000\r\n"
		     "a=rtpmap:32 MPV/90000\r\n"
		     "a=sendrecv\r\n";
const char sdp_b[] = "v=0\r\n"
		     "o=bob 2808844564 2808844564 IN IP4 5.6.7.8\r\n"
		     "s=-\r\n"
		     "c=IN IP4 5.6.7.8\r\n"
		     "t=0 0\r\n"
		     "m=audio 49174 RTP/AVP 0\r\n"
		     "a=rtpmap:0 PCMU/8000\r\n"
		     "a=sendrecv\r\n"
		     "m=video 49170 RTP/AVP 32\r\n"
		     "a=rtpmap:32 MPV/90000\r\n"
		     "a=sendrecv\r\n";


static void stop_test(void)
{
	re_cancel();
}


static void abort_test(struct test *test, int err)
{
	test->err = err;
	re_cancel();
}


static void exit_handler(void *arg)
{
	(void)arg;
	re_cancel();
}


static void check_ack(void *arg)
{
	struct test *test = arg;
	bool ack_a = sipsess_ack_pending(test->a);
	bool ack_b = sipsess_ack_pending(test->b);

	test->ack_a |= ack_a;
	test->ack_b |= ack_b;

	if (ack_a || ack_b)
		tmr_start(&test->ack_tmr, 1, check_ack, test);
	else
		stop_test();
}


static void wait_for_ack(struct test *test)
{
	test->ack_a = sipsess_ack_pending(test->a);
	test->ack_b = sipsess_ack_pending(test->b);

	if (!test->ack_a && !test->ack_b)
		return;

	tmr_start(&test->ack_tmr, 1, check_ack, test);
}


static void send_answer_b(void *arg)
{
	struct test *test = arg;
	int err;

	err = sipsess_answer(test->b, 200, "Answering", NULL, NULL);
	if (err) {
		abort_test(test, err);
	}
}


static int make_sdp(struct mbuf **mbp, const char *sdp)
{
	struct mbuf *desc;
	int err;

	desc = mbuf_alloc(strlen(sdp) + 1);
	if (!desc)
		return ENOMEM;

	err = mbuf_write_str(desc, sdp);
	TEST_ERR(err);

	mbuf_set_pos(desc, 0);
out:
	if (err)
		mem_deref(desc);
	else
		*mbp = desc;

	return err;
}


static void send_update_a(void *arg)
{
	struct test *test = arg;
	struct mbuf *desc = NULL;
	int err;

	err = make_sdp(&desc, sdp_a);
	TEST_ERR(err);

	err = sipsess_modify(test->a, desc);
	TEST_ERR(err);

out:
	mem_deref(desc);
	if (err)
		abort_test(test, err);

}


static void send_update_b(void *arg)
{
	struct test *test = arg;
	struct mbuf *desc = NULL;
	int err;

	err = make_sdp(&desc, sdp_b);
	TEST_ERR(err);

	err = sipsess_modify(test->b, desc);
	TEST_ERR(err);

out:
	mem_deref(desc);
	if (err)
		abort_test(test, err);

}


static int desc_handler(struct mbuf **descp, const struct sa *src,
				const struct sa *dst, void *arg)
{
	struct test *test = arg;
	(void)src;
	(void)dst;

	test->desc = mbuf_alloc(1);
	if (!test->desc)
		return ENOMEM;

	*descp = test->desc;
	return 0;
}


static int desc_handler_a(struct mbuf **descp, const struct sa *src,
				const struct sa *dst, void *arg)
{
	struct mbuf *desc;
	int err = 0;
	(void)src;
	(void)dst;
	(void)arg;

	err = make_sdp(&desc, sdp_a);
	TEST_ERR(err);

	*descp = desc;

out:
	return err;
}


static int offer_handler_a(struct mbuf **descp, const struct sip_msg *msg,
			   void *arg)
{
	struct test *test = arg;
	(void)descp;
	(void)msg;

	if (test->sdp_state == INITIAL || test->sdp_state == EARLY_CONFIRMED)
		test->sdp_state = OFFER_RECEIVED;

	if (!pl_strcmp(&msg->met, "UPDATE"))
		test->upd_a = true;

	test->offer_a = true;

	return 0;
}


static int offer_handler_b(struct mbuf **descp, const struct sip_msg *msg,
			   void *arg)
{
	struct test *test = arg;
	(void)msg;
	int err = 0;

	if (test->sdp_state == INITIAL || test->sdp_state == EARLY_CONFIRMED)
		test->sdp_state = OFFER_RECEIVED;

	if (!pl_strcmp(&msg->met, "UPDATE"))
		test->upd_b = true;

	test->offer_b = true;

	if (test->offer_action == OFFER_ANSW) {
		err = make_sdp(descp, sdp_b);
		TEST_ERR(err);
	}

out:
	return err;
}


static int answer_handler_a(const struct sip_msg *msg, void *arg)
{
	struct test *test = arg;
	test->answr_a = true;
	if (mbuf_get_left(msg->mb))
		test->sdp_state = ANSWER_RECEIVED;

	if (sip_msg_hdr_has_value(msg, SIP_HDR_SUPPORTED, "100rel"))
		test->rel100_a |= (enum rel100_mode)REL100_SUPPORTED;

	if (sip_msg_hdr_has_value(msg, SIP_HDR_REQUIRE, "100rel"))
		test->rel100_a |= (enum rel100_mode)REL100_REQUIRE;

	if (!pl_strcmp(&msg->cseq.met, "UPDATE")) {
		if (msg->scode < 200 || msg->scode > 299) {
			abort_test(test, msg->scode);
			return msg->scode;
		}

		tmr_start(&test->ans_tmr, 0, send_answer_b, test);
	}

	if (test->answ_action == ANSW_CANCEL)
		wait_for_ack(test);

	return 0;
}


static int answer_handler_b(const struct sip_msg *msg, void *arg)
{
	struct test *test = arg;
	test->answr_b = true;
	if (mbuf_get_left(msg->mb))
		test->sdp_state = ANSWER_RECEIVED;

	if (sip_msg_hdr_has_value(msg, SIP_HDR_SUPPORTED, "100rel"))
		test->rel100_state_b |= REL100_SUPPORTED;

	if (sip_msg_hdr_has_value(msg, SIP_HDR_REQUIRE, "100rel"))
		test->rel100_state_b |= REL100_REQUIRE;

	if (!pl_strcmp(&msg->cseq.met, "UPDATE")) {
		if (msg->scode < 200 || msg->scode > 299) {
			abort_test(test, msg->scode);
			return msg->scode;
		}

		tmr_start(&test->ans_tmr, 0, send_answer_b, test);
	}

	return 0;
}


static void progr_handler_a(const struct sip_msg *msg, void *arg)
{
	struct test *test = arg;
	(void)msg;

	test->progr_a = true;
}


static void prack_handler(const struct sip_msg *msg, void *arg)
{
	struct test *test = arg;
	(void)msg;

	if (test->sdp_state == ANSWER_RECEIVED)
		test->sdp_state = EARLY_CONFIRMED;

	if (test->prack_action)
		tmr_start(&test->ans_tmr, 0, test->prack_action, test);
}


static void estab_handler_a(const struct sip_msg *msg, void *arg)
{
	struct test *test = arg;
	(void)msg;

	test->estab_a = true;
	if (test->estab_b)
		stop_test();
}


static void estab_handler_b(const struct sip_msg *msg, void *arg)
{
	struct test *test = arg;
	(void)msg;

	test->estab_b = true;
	if (test->estab_a)
		stop_test();
}


static void close_handler(int err, const struct sip_msg *msg, void *arg)
{
	struct test *test = arg;
	const struct sip_hdr *hdr = sip_msg_hdr(msg, SIP_HDR_REASON);

	if (hdr)
		(void)pl_strcpy(&hdr->val, test->close_reason,
				sizeof(test->close_reason));

	if (!err && test->conn_action == CONN_BUSY)
		err = EBUSY;

	abort_test(test, err ? err : ENOMEM);
}


static void conn_handler(const struct sip_msg *msg, void *arg)
{
	struct test *test = arg;
	struct mbuf *desc = NULL;
	int err;
	char *hdrs = test->rel100_b == REL100_REQUIRED ?
		     "Require: 100rel\r\n" : "";

	if (mbuf_get_left(msg->mb)) {
		test->sdp_state = OFFER_RECEIVED;
		test->offer_b = true;
	}

	if (sip_msg_hdr_has_value(msg, SIP_HDR_SUPPORTED, "100rel"))
		test->rel100_state_b |= REL100_SUPPORTED;

	if (sip_msg_hdr_has_value(msg, SIP_HDR_REQUIRE, "100rel"))
		test->rel100_state_b |= REL100_REQUIRE;

	err = make_sdp(&desc, sdp_b);
	TEST_ERR(err);

	test->desc = desc;

	if (test->conn_action & CONN_PROGRESS
	    || test->conn_action & CONN_PROGR_ANS
	    || test->conn_action & CONN_PROGR_UPD) {
		err = sipsess_accept(&test->b, test->sock, msg, 183,
				"Progress", test->rel100_b, "b",
				"application/sdp", desc, NULL, NULL, false,
				offer_handler_b, answer_handler_b,
				estab_handler_b, NULL, NULL, close_handler,
				test, hdrs);
		if (err != test->progr_ret_code) {
			test->progr_ret_code = err;
			goto out;
		}

		if (err)
			mem_deref(desc);

		err = sipsess_set_prack_handler(test->b, prack_handler);
		if (err)
			abort_test(test, err);
	}

	if (test->conn_action & CONN_PROGR_ANS) {
		err = sipsess_answer(test->b, 200, "Answering", NULL, NULL);
		if (err != test->answ_ret_code) {
			test->answ_ret_code = err;
			goto out;
		}
	}
	else if (test->conn_action & CONN_PROGR_UPD) {
		mem_deref(desc);
		desc = mbuf_alloc(0);
		if (!desc) {
			err = ENOMEM;
			goto out;
		}

		mbuf_set_pos(desc, 0);
		test->desc = desc;

		err = sipsess_modify(test->b, desc);
		TEST_ERR(err);
	}
	else if (test->conn_action & CONN_ANSWER) {
		err = sipsess_accept(&test->b, test->sock, msg, 200, "OK",
				test->rel100_b, "b", "application/sdp",
				desc, NULL, NULL, false, offer_handler_b,
				answer_handler_b, estab_handler_b, NULL, NULL,
				close_handler, test, hdrs);
		if (err != test->answ_ret_code) {
			test->answ_ret_code = err;
			goto out;
		}
	}
	else if (test->conn_action & CONN_BUSY) {
		err = sipsess_accept(&test->b, test->sock, msg, 180,
				"Ringing", test->rel100_b, "b",
				"application/sdp", NULL, NULL, NULL, false,
				offer_handler_b, answer_handler_b,
				estab_handler_b, NULL, NULL, close_handler,
				test, hdrs);
		if (err != test->answ_ret_code) {
			test->answ_ret_code = err;
			goto out;
		}
		err |= sipsess_reject(test->b, 486, "Busy Here", NULL);
		if (err != test->answ_ret_code) {
			test->answ_ret_code = err;
			goto out;
		}
	}

	if (test->conn_action & (CONN_ANSWER | CONN_PROGR_ANS | CONN_BUSY))
		mem_deref(desc);

	return;

out:
	mem_deref(desc);
	abort_test(test, err);
}


static void conn_transfer_handler(const struct sip_msg *msg, void *arg)
{
	struct test *test = arg;
	int err = 0;

	if (test->blind_transfer) {
		conn_handler(msg, arg);
	}
	else {
		err = sip_replyf(test->sip, msg, 302, "Moved Temporarily",
			"Contact: \"alt retest\" "
			"<sip:127.0.0.1:%u>\r\n\r\n", test->altaddr_port);
		if (err) {
			abort_test(test, err);
		}
	}

	return;
}


static void conn_redirect_handler(const struct sip_msg *msg, void *arg)
{
	struct test *test = arg;
	struct sip_strans *st = NULL;
	int err = 0;

	if (!test->redirected) {
		test->redirected = true;

		if (test->redirect_early)
			err = sip_treplyf(&st, NULL, test->sip, msg, false,
				180, "Ringing",
				"Contact: <sip:b@127.0.0.1:%u>\r\n"
				"Content-Length: 0\r\n\r\n",
				test->altaddr_port);

		err |= sip_treplyf(&st, NULL, test->sip, msg, false,
			302, "Moved Temporarily",
			"Contact: <sip:b@127.0.0.1:%u>\r\n"
			"Content-Length: 0\r\n\r\n",
			test->altaddr_port);
		if (err)
			abort_test(test, err);
		return;
	}

	/* The 3xx did not create a dialog: the INVITE to the new target
	 * must have no To-tag and keep the Call-ID (RFC 3261 8.1.3.4) */
	if (pl_isset(&msg->to.tag) ||
	    pl_strcmp(&msg->callid,
		      sip_dialog_callid(sipsess_dialog(test->a)))) {
		abort_test(test, EPROTO);
		return;
	}

	conn_handler(msg, arg);
}


static void close_redirect_handler(int err, const struct sip_msg *msg,
				   void *arg)
{
	struct test *test = arg;

	if (err || !msg || msg->scode != 302) {
		close_handler(err, msg, arg);
		return;
	}

	test->redirect_closed = true;
	re_cancel();
}


enum cancel_when {
	HANGUP_ON_INVITE,
	HANGUP_ON_PROGRESS,
	HANGUP_ON_ANSWER,
	HANGUP_ON_OFFER
};


enum cancel_reply {
	REPLY_RINGING,
	REPLY_TRYING,
	REPLY_SDP,
	REPLY_RELIABLE,
	REPLY_REJECT,
	REPLY_AUTH,
	REPLY_REDIRECT,
	REPLY_ACCEPT,
	REPLY_NONE
};


enum cancel_finish {
	FINISH_NORMAL,
	FINISH_SHUTDOWN,
	FINISH_TRANSPORT
};


/* Defaults: hang up on INVITE, send 180, and finish normally. */
struct cancel_scenario {
	const char *name;
	enum cancel_when hangup;
	enum cancel_reply reply;
	enum cancel_finish finish;
	bool no_offer;
	bool prack_pending;
	bool accept_after_prack;
	bool barrier;
	bool expect_cancel;
};


struct cancel_test {
	struct sip *peer;
	struct sipsess *sess;
	const struct sip_msg *invite;
	struct sa peer_addr;
	struct tmr done;
	const struct cancel_scenario *scenario;
	bool prack;
	bool hungup;
	bool provisional;
	bool received_progress;
	bool cancel;
	bool ack;
	bool bye;
	bool close_after_ack;
	bool barrier_done;
	bool callback;
	bool exited;
	int err;
};


static void cancel_hangup(struct cancel_test *t)
{
	t->sess = mem_deref(t->sess);
	t->hungup = !t->sess;
}


static int cancel_check_reject_answer(const struct sip_msg *msg)
{
	struct sdp_session *sdp = NULL;
	struct mbuf *offer = NULL;
	struct sa addr;
	struct le *le;
	int err;

	if (!mbuf_get_left(msg->mb))
		return EPROTO;

	(void)sa_set_str(&addr, "127.0.0.1", 0);
	err = sdp_session_alloc(&sdp, &addr);
	if (err)
		goto out;

	err = make_sdp(&offer, sdp_b);
	if (err)
		goto out;

	err = sdp_decode(sdp, offer, true);
	if (err)
		goto out;

	err = sdp_decode(sdp, msg->mb, false);
	if (err)
		goto out;

	if (list_count(sdp_session_medial(sdp, false)) != 2) {
		err = EBADMSG;
		goto out;
	}

	for (le = sdp_session_medial(sdp, false)->head; le; le = le->next) {
		const struct sdp_media *media = le->data;

		/* Decoding the answer clears formats from the seeded offer. */
		if (!sdp_media_format_lst(media, false)->head ||
		    sdp_media_rport(media)) {
			err = EPROTO;
			break;
		}
	}
out:
	mem_deref(sdp);
	mem_deref(offer);
	return err;
}


int test_sipsess_cancel_reject_answer(void)
{
	static const char session[] = "v=0\r\n"
		"o=bob 2808844564 2808844564 IN IP4 5.6.7.8\r\n"
		"s=-\r\n"
		"c=IN IP4 5.6.7.8\r\n"
		"t=0 0\r\n";
	static const struct {
		const char *media;
		bool session;
		bool valid;
	} cases[] = {
		{"", false, false},
		{"", true, false},
		{"m=audio 0 RTP/AVP 0\r\n", true, false},
		{"m=video 0 RTP/AVP 32\r\n", true, false},
		{"m=audio 0 RTP/AVP 0\r\n"
		 "m=video 0 RTP/AVP 32\r\n", true, true},
		{"m=audio 0 RTP/AVP\r\n"
		 "m=video 0 RTP/AVP 32\r\n", true, false},
		{"m=audio 0 RTP/AVP 0\r\n"
		 "m=video 0 RTP/AVP\r\n", true, false},
		{"m=audio 49174 RTP/AVP 0\r\n"
		 "m=video 0 RTP/AVP 32\r\n", true, false},
		{"m=audio 0 RTP/AVP 0\r\n"
		 "m=video 49170 RTP/AVP 32\r\n", true, false},
	};
	struct sip_msg msg = {0};
	int err = 0;

	msg.mb = mbuf_alloc(256);
	if (!msg.mb)
		return ENOMEM;

	for (size_t i = 0; i < RE_ARRAY_SIZE(cases); ++i) {
		mbuf_rewind(msg.mb);
		if (cases[i].session) {
			err = mbuf_write_str(msg.mb, session);
			TEST_ERR(err);
		}

		err = mbuf_write_str(msg.mb, cases[i].media);
		TEST_ERR(err);
		mbuf_set_pos(msg.mb, 0);
		err = cancel_check_reject_answer(&msg);
		if (err == ENOMEM)
			goto out;

		ASSERT_EQ(cases[i].valid, !err);
		err = 0;
	}

out:
	mem_deref(msg.mb);
	return err;
}


static void cancel_callback(const struct sip_msg *msg, void *arg)
{
	struct cancel_test *t = arg;
	(void)msg;

	t->callback = true;
}


static int cancel_answer(const struct sip_msg *msg, void *arg)
{
	struct cancel_test *t = arg;
	(void)msg;

	if (t->scenario->hangup == HANGUP_ON_ANSWER) {
		cancel_hangup(t);
		return EPROTO;
	}

	t->callback = true;
	return 0;
}


static int cancel_offer(struct mbuf **descp, const struct sip_msg *msg,
			void *arg)
{
	(void)descp;
	(void)msg;
	cancel_hangup(arg);
	return EPROTO;
}


static void cancel_close(int err, const struct sip_msg *msg, void *arg)
{
	struct cancel_test *t = arg;
	(void)err;
	(void)msg;

	t->callback = true;
}


static void cancel_progress(const struct sip_msg *msg, void *arg)
{
	struct cancel_test *t = arg;
	(void)msg;

	if (t->scenario->hangup == HANGUP_ON_PROGRESS && !t->hungup)
		cancel_hangup(t);
	else if (!t->hungup && (t->scenario->hangup == HANGUP_ON_ANSWER ||
			       t->scenario->hangup == HANGUP_ON_OFFER))
		return;
	else
		t->callback = true;
}


static void cancel_done(void *arg)
{
	(void)arg;

	re_cancel();
}


static void cancel_exit(void *arg)
{
	struct cancel_test *t = arg;

	t->exited = true;
	re_cancel();
}


static int cancel_check_ack_packet(const uint8_t *pkt, size_t len)
{
	struct sip_msg *msg = NULL;
	struct mbuf *mb = mbuf_alloc(len);
	int err;

	if (!mb)
		return ENOMEM;

	err = mbuf_write_mem(mb, pkt, len);
	mb->pos = 0;

	if (!err)
		err = sip_msg_decode(&msg, mb);

	if (!err)
		err = cancel_check_reject_answer(msg);

	mem_deref(msg);
	mem_deref(mb);
	return err;
}


static void cancel_trace(bool tx, enum sip_transp tp, const struct sa *src,
			 const struct sa *dst, const uint8_t *pkt, size_t len,
			 void *arg)
{
	struct cancel_test *t = arg;
	(void)tp;
	(void)src;
	(void)dst;

	if (tx && len >= 7 && !memcmp(pkt, "CANCEL ", 7) &&
	    (!t->provisional || !t->received_progress)) {
		t->err = EPROTO;
		re_cancel();
	}

	if (!tx && len >= 8 && !memcmp(pkt, "SIP/2.0 ", 8) &&
	    len > 8 && pkt[8] == '1')
		t->received_progress = true;

	if (tx && t->hungup && len >= 7 && !memcmp(pkt, "INVITE ", 7) &&
	    !t->invite) {
		t->err = EPROTO;
		re_cancel();
	}

	/* Check the outgoing ACK as well as the one received by the peer. */
	if (tx && t->scenario->reply == REPLY_ACCEPT &&
	    t->scenario->no_offer && len >= 4 &&
	    !memcmp(pkt, "ACK ", 4)) {
		t->err = cancel_check_ack_packet(pkt, len);
		if (t->err)
			re_cancel();
	}

	if (!tx && t->bye && len >= 11 &&
	    !memcmp(pkt, "SIP/2.0 200", 11))
		tmr_start(&t->done, 0, cancel_done, NULL);
}


static void cancel_barrier(int err, const struct sip_msg *msg, void *arg)
{
	struct cancel_test *t = arg;

	if (err || !msg || msg->scode != 200)
		t->err = err ? err : EPROTO;

	t->barrier_done = true;
	re_cancel();
}


static int cancel_reply_invite(
	struct cancel_test *t, const struct sip_msg *msg,
	enum cancel_reply reply
) {
	uint16_t code;
	bool provisional = false;
	int err;

	switch (reply) {
	case REPLY_NONE:
		re_cancel();
		return 0;

	case REPLY_REJECT:
	case REPLY_AUTH:
	case REPLY_REDIRECT:
		code = reply == REPLY_REJECT ? 486 :
		       reply == REPLY_AUTH ? 401 : 302;
		return sip_replyf(t->peer, msg, code, "Rejected",
				  "Contact: <sip:b@%J>\r\n"
				  "WWW-Authenticate: Digest realm=\"test\", "
				  "nonce=\"test\"\r\n"
				  "Content-Length: 0\r\n\r\n", &t->peer_addr);

	case REPLY_ACCEPT:
	case REPLY_SDP:
	case REPLY_RELIABLE:
		provisional = reply != REPLY_ACCEPT;
		err = sip_replyf(t->peer, msg, provisional ? 180 : 200,
				 provisional ? "Ringing" : "OK",
				 "Contact: <sip:b@%J>\r\n"
				 "%s"
				 "Content-Type: application/sdp\r\n"
				 "Content-Length: %zu\r\n\r\n%s",
				 &t->peer_addr, reply == REPLY_RELIABLE ?
				 "Require: 100rel\r\nRSeq: 1\r\n" : "",
				 strlen(sdp_b), sdp_b);
		break;

	case REPLY_RINGING:
	case REPLY_TRYING:
		provisional = true;
		err = sip_reply(t->peer, msg,
				reply == REPLY_TRYING ? 100 : 180,
				"Progress");
		break;

	default:
		return EINVAL;
	}

	if (!err && provisional)
		t->provisional = true;

	return err;
}


static int cancel_handle_invite(struct cancel_test *t,
				const struct sip_msg *msg)
{
	if (t->invite) {
		/* Retransmissions must not start a new logical transaction. */
		return pl_cmp(&msg->via.branch, &t->invite->via.branch) ?
			EPROTO : 0;
	}

	t->invite = mem_ref((void *)msg);
	if (t->scenario->hangup == HANGUP_ON_INVITE)
		cancel_hangup(t);

	return cancel_reply_invite(t, msg, t->scenario->reply);
}


static bool cancel_matches_invite(const struct sip_msg *msg,
				  const struct sip_msg *invite)
{
	return invite &&
		!pl_cmp(&msg->via.branch, &invite->via.branch) &&
		!pl_cmp(&msg->callid, &invite->callid) &&
		!pl_cmp(&msg->ruri, &invite->ruri) &&
		!pl_cmp(&msg->from.val, &invite->from.val) &&
		!pl_cmp(&msg->to.val, &invite->to.val) &&
		msg->cseq.num == invite->cseq.num &&
		sa_cmp(&msg->src, &invite->src, SA_ALL) &&
		sa_cmp(&msg->dst, &invite->dst, SA_ALL);
}


static int cancel_reply_final(struct cancel_test *t)
{
	if (t->scenario->accept_after_prack)
		return cancel_reply_invite(t, t->invite, REPLY_ACCEPT);

	return sip_reply(t->peer, t->invite, 487, "Request Terminated");
}


static int cancel_handle_cancel(struct cancel_test *t,
				const struct sip_msg *msg)
{
	int err;

	if (!t->hungup || !t->provisional ||
	    !cancel_matches_invite(msg, t->invite))
		return EPROTO;

	t->cancel = true;
	err = sip_reply(t->peer, msg, 200, "OK");
	/* Reliable progress must be PRACKed before the final INVITE reply. */
	if (!err && (t->scenario->reply != REPLY_RELIABLE || t->prack))
		err = cancel_reply_final(t);
	return err;
}


static int cancel_handle_prack(struct cancel_test *t,
			       const struct sip_msg *msg)
{
	int err = 0;

	if (!t->invite)
		return EPROTO;

	t->prack = msg->rack.rel_seq == 1 &&
		   msg->rack.cseq == t->invite->cseq.num &&
		   !pl_strcmp(&msg->rack.met, "INVITE");
	if (!t->prack)
		return EPROTO;

	if (t->scenario->no_offer) {
		err = cancel_check_reject_answer(msg);
		if (err)
			return err;
	}

	if (!t->scenario->prack_pending)
		err = sip_reply(t->peer, msg, 200, "OK");
	/* CANCEL and PRACK may arrive in either order. */
	if (!err && t->cancel)
		err = cancel_reply_final(t);
	return err;
}


static int cancel_handle_ack(struct cancel_test *t, const struct sip_msg *msg)
{
	t->ack = t->invite &&
		 !pl_cmp(&msg->callid, &t->invite->callid) &&
		 msg->cseq.num == t->invite->cseq.num;
	if (t->scenario->reply == REPLY_ACCEPT && t->scenario->no_offer) {
		int err = cancel_check_reject_answer(msg);
		if (err)
			return err;
	}

	if (t->scenario->accept_after_prack && mbuf_get_left(msg->mb))
		return EPROTO;

	if (!t->close_after_ack && t->scenario->reply != REPLY_ACCEPT &&
	    !t->scenario->accept_after_prack) {
		t->ack = t->ack && !pl_cmp(&msg->via.branch,
					   &t->invite->via.branch);
		re_cancel();
	}
	return 0;
}


static bool cancel_peer_handler(const struct sip_msg *msg, void *arg)
{
	struct cancel_test *t = arg;
	int err = 0;

	if (!pl_strcmp(&msg->met, "INVITE"))
		err = cancel_handle_invite(t, msg);
	else if (!pl_strcmp(&msg->met, "CANCEL"))
		err = cancel_handle_cancel(t, msg);
	else if (!pl_strcmp(&msg->met, "PRACK") &&
		 t->scenario->reply == REPLY_RELIABLE)
		err = cancel_handle_prack(t, msg);
	else if (!pl_strcmp(&msg->met, "ACK"))
		err = cancel_handle_ack(t, msg);
	else if (!pl_strcmp(&msg->met, "BYE") &&
		 (t->scenario->reply == REPLY_ACCEPT ||
		  t->scenario->accept_after_prack)) {
		t->bye = true;
		err = sip_reply(t->peer, msg, 200, "OK");
	}
	else if (!pl_strcmp(&msg->met, "OPTIONS") && t->close_after_ack)
		err = sip_reply(t->peer, msg, 200, "OK");

	if (err) {
		t->err = err;
		re_cancel();
	}

	return true;
}


static int cancel_wait(struct cancel_test *t)
{
	int err = re_main_timeout(1000);

	return err ? err : t->err;
}


static int cancel_retry_barrier(struct cancel_test *t, struct sip *sip,
				const char *uri)
{
	struct sip_request *barrier = NULL;
	int err;

	t->close_after_ack = true;
	err = sip_requestf(&barrier, sip, true, "OPTIONS", uri,
			   NULL, NULL, NULL, cancel_barrier, t,
			   "To: <sip:b@localhost>\r\n"
			   "From: <sip:a@localhost>;tag=barrier\r\n"
			   "Call-ID: barrier\r\n"
			   "CSeq: 1 OPTIONS\r\n"
			   "Content-Length: 0\r\n\r\n");
	TEST_ERR(err);

	/* The peer answers OPTIONS after any queued retry. */
	err = cancel_wait(t);
	TEST_ERR(err);
	ASSERT_TRUE(!barrier);
	ASSERT_TRUE(t->barrier_done);

out:
	mem_deref(barrier);
	return err;
}


static int cancel_test_run(const struct cancel_scenario *scenario,
			   enum sip_transp tp)
{
	struct cancel_test t = {0};
	struct sip *sip = NULL;
	struct sipsess_sock *sock = NULL;
	struct sip_lsnr *lsnr = NULL;
	struct sa addr;
	char uri[128];
	sipsess_offer_h *offerh = NULL;
	int err;

	tmr_init(&t.done);

	t.scenario = scenario;
	if (scenario->hangup == HANGUP_ON_OFFER)
		offerh = cancel_offer;

	err = sip_alloc(&sip, NULL, 32, 32, 32, "caller", cancel_exit, &t);
	TEST_ERR(err);

	sip_set_trace_handler(sip, cancel_trace);
	err = sip_alloc(&t.peer, NULL, 32, 32, 32, "peer", NULL, NULL);
	TEST_ERR(err);
	err = sa_set_str(&addr, "127.0.0.1", 0);
	TEST_ERR(err);
	err = sip_transp_add(sip, tp, &addr);
	TEST_ERR(err);
	err = sip_transp_add(t.peer, tp, &addr);
	TEST_ERR(err);
	err = sip_transp_laddr(t.peer, &addr, tp, NULL);
	TEST_ERR(err);
	t.peer_addr = addr;
	err = sip_listen(&lsnr, t.peer, true, cancel_peer_handler, &t);
	TEST_ERR(err);
	err = sipsess_listen(&sock, sip, 32, NULL, NULL);
	TEST_ERR(err);
	re_snprintf(uri, sizeof(uri), "sip:b@%J%s", &addr,
		    sip_transp_param(tp));
	err = sipsess_connect(&t.sess, sock, uri, NULL, "sip:a@127.0.0.1",
			      "a", NULL, 0, "application/sdp", NULL, NULL,
			      false, NULL,
			      t.scenario->no_offer ? NULL : desc_handler_a,
			      offerh, cancel_answer,
			      cancel_progress, cancel_callback, NULL, NULL,
			      cancel_close,
			      &t, t.scenario->reply == REPLY_RELIABLE ?
			      "Supported: 100rel\r\n" : NULL);
	TEST_ERR(err);

	err = cancel_wait(&t);
	TEST_ERR(err);
	ASSERT_TRUE(t.invite != NULL);
	ASSERT_TRUE(t.hungup);
	if (t.scenario->finish == FINISH_SHUTDOWN) {
		ASSERT_EQ(2, mem_nrefs(sock));
		sip_close(sip, true);
	}
	else if (t.scenario->finish == FINISH_TRANSPORT) {
		t.invite = mem_deref((void *)t.invite);
		sip_transp_flush(t.peer);
		sip_close(sip, false);
		err = cancel_wait(&t);
		TEST_ERR(err);
		ASSERT_TRUE(t.exited);
	}
	else {
		ASSERT_TRUE(t.ack);
		ASSERT_TRUE(t.cancel == t.scenario->expect_cancel);
		ASSERT_TRUE(t.provisional == t.scenario->expect_cancel);
		ASSERT_TRUE(t.scenario->reply != REPLY_RELIABLE || t.prack);
		ASSERT_TRUE((t.scenario->reply != REPLY_ACCEPT &&
			     !t.scenario->accept_after_prack) || t.bye);
		if (t.scenario->barrier) {
			err = cancel_retry_barrier(&t, sip, uri);
			TEST_ERR(err);
		}
	}

	if (t.err) {
		err = t.err;
		goto out;
	}

	ASSERT_TRUE(!t.callback);
	if (t.scenario->prack_pending) {
		ASSERT_EQ(2, mem_nrefs(sock));
		sip_close(sip, true);
	}

	ASSERT_EQ(1, mem_nrefs(sock));

out:
	tmr_cancel(&t.done);
	mem_deref(t.sess);
	mem_deref((void *)t.invite);
	mem_deref(lsnr);
	mem_deref(sock);
	if (sip) {
		sip_close(sip, true);
		mem_deref(sip);
	}

	if (t.peer) {
		sip_close(t.peer, true);
		mem_deref(t.peer);
	}

	if (err && err != ESKIPPED)
		DEBUG_WARNING("cancel %s (%s) failed (%m)\n", t.scenario->name,
			      sip_transp_name(tp), err);
	return err;
}


int test_sipsess_cancel_early(void)
{
	static const struct cancel_scenario scenario = {
		.name = "early", .expect_cancel = true,
	};
	int err = cancel_test_run(&scenario, SIP_TRANSP_UDP);
	return err ? err : cancel_test_run(&scenario, SIP_TRANSP_TCP);
}


int test_sipsess_cancel_reliable(void)
{
	static const struct cancel_scenario cases[] = {
		{
			.name = "reliable", .reply = REPLY_RELIABLE,
			.expect_cancel = true,
		},
		{
			.name = "reliable after progress",
			.hangup = HANGUP_ON_PROGRESS, .reply = REPLY_RELIABLE,
			.expect_cancel = true,
		},
		{
			.name = "answer error", .hangup = HANGUP_ON_ANSWER,
			.reply = REPLY_RELIABLE, .expect_cancel = true,
		},
		{
			.name = "reliable offer", .reply = REPLY_RELIABLE,
			.no_offer = true, .expect_cancel = true,
		},
		{
			.name = "offer error", .hangup = HANGUP_ON_OFFER,
			.reply = REPLY_RELIABLE, .no_offer = true,
			.expect_cancel = true,
		},
		{
			.name = "repeated offer", .reply = REPLY_RELIABLE,
			.no_offer = true, .accept_after_prack = true,
			.expect_cancel = true,
		},
		{
			.name = "PRACK pending", .reply = REPLY_RELIABLE,
			.prack_pending = true, .expect_cancel = true,
		},
	};

	for (size_t i = 0; i < RE_ARRAY_SIZE(cases); ++i) {
		int err = cancel_test_run(&cases[i], SIP_TRANSP_UDP);
		if (err)
			return err;
	}

	return 0;
}


int test_sipsess_cancel_paths(void)
{
	static const struct cancel_scenario cases[] = {
		{
			.name = "trying", .reply = REPLY_TRYING,
			.expect_cancel = true,
		},
		{
			.name = "after progress", .hangup = HANGUP_ON_PROGRESS,
			.expect_cancel = true,
		},
		{.name = "rejected", .reply = REPLY_REJECT},
		{
			.name = "authentication", .reply = REPLY_AUTH,
			.barrier = true,
		},
		{
			.name = "redirect", .reply = REPLY_REDIRECT,
			.barrier = true,
		},
		{.name = "accepted", .reply = REPLY_ACCEPT},
		{
			.name = "accepted offer", .reply = REPLY_ACCEPT,
			.no_offer = true,
		},
		{
			.name = "shutdown", .reply = REPLY_NONE,
			.finish = FINISH_SHUTDOWN,
		},
		{
			.name = "SDP", .reply = REPLY_SDP,
			.expect_cancel = true,
		},
		{
			.name = "SDP after progress",
			.hangup = HANGUP_ON_PROGRESS,
			.reply = REPLY_SDP, .expect_cancel = true,
		},
	};
	static const struct cancel_scenario transport = {
		.name = "transport", .reply = REPLY_NONE,
		.finish = FINISH_TRANSPORT,
	};
	int err;

	for (size_t i = 0; i < RE_ARRAY_SIZE(cases); ++i) {
		err = cancel_test_run(&cases[i], SIP_TRANSP_UDP);
		if (err)
			return err;
	}

	return cancel_test_run(&transport, SIP_TRANSP_TCP);
}


static bool cancel_unexpected_invite(const struct sip_msg *msg, void *arg)
{
	struct cancel_test *t = arg;
	(void)msg;

	t->err = EPROTO;
	re_cancel();
	return true;
}


int test_sipsess_cancel_dns(void)
{
	static const struct cancel_scenario dns_scenario = {.name = "DNS"};
	struct cancel_test t = {0};
	struct sip *sip = NULL;
	struct sipsess_sock *sock = NULL;
	struct sip_lsnr *lsnr = NULL;
	struct dns_server *dns = NULL;
	struct dnsc *dnsc = NULL;
	struct sa addr;
	char uri[128];
	int err;

	t.scenario = &dns_scenario;
	err = sip_alloc(&t.peer, NULL, 32, 32, 32, "peer", NULL, NULL);
	TEST_ERR(err);
	err = sa_set_str(&addr, "127.0.0.1", 0);
	TEST_ERR(err);
	err = sip_transp_add(t.peer, SIP_TRANSP_UDP, &addr);
	TEST_ERR(err);
	err = sip_transp_laddr(t.peer, &addr, SIP_TRANSP_UDP, NULL);
	TEST_ERR(err);
	err = sip_listen(&lsnr, t.peer, true, cancel_unexpected_invite, &t);
	TEST_ERR(err);
	err = dns_server_alloc(&dns, "127.0.0.1");
	TEST_ERR(err);
	err = dns_server_add_a(dns, "example.com", sa_in(&addr), 1);
	TEST_ERR(err);
	err = dnsc_alloc(&dnsc, NULL, &dns->addr, 1);
	TEST_ERR(err);
	err = sip_alloc(&sip, dnsc, 32, 32, 32, "caller", cancel_exit, &t);
	TEST_ERR(err);
	sip_set_trace_handler(sip, cancel_trace);
	sa_set_port(&addr, 0);
	err = sip_transp_add(sip, SIP_TRANSP_UDP, &addr);
	TEST_ERR(err);
	err = sipsess_listen(&sock, sip, 32, NULL, NULL);
	TEST_ERR(err);
	err = sip_transp_laddr(t.peer, &addr, SIP_TRANSP_UDP, NULL);
	TEST_ERR(err);
	re_snprintf(uri, sizeof(uri), "sip:b@example.com:%u", sa_port(&addr));
	err = sipsess_connect(&t.sess, sock, uri, NULL, "sip:a@127.0.0.1",
			      "a", NULL, 0, "application/sdp", NULL, NULL,
			      false, NULL, desc_handler_a, NULL, NULL,
			      cancel_progress, cancel_callback, NULL, NULL,
			      cancel_close, &t, NULL);
	TEST_ERR(err);
	cancel_hangup(&t);
	ASSERT_TRUE(!t.sess);
	sip_close(sip, false);

	err = re_main_timeout(1000);
	TEST_ERR(err);

	if (t.err) {
		err = t.err;
		goto out;
	}

	ASSERT_TRUE(t.exited);
	ASSERT_TRUE(!t.callback);
	ASSERT_EQ(1, mem_nrefs(sock));

out:
	mem_deref(t.sess);
	mem_deref(sock);
	mem_deref(lsnr);
	if (sip) {
		sip_close(sip, true);
		mem_deref(sip);
	}

	if (t.peer) {
		sip_close(t.peer, true);
		mem_deref(t.peer);
	}

	mem_deref(dnsc);
	mem_deref(dns);
	return err;
}


int test_sipsess(void)
{
	struct test test;
	struct sa laddr;
	char to_uri[256];
	int err;
	uint16_t port;
	char *callid;

	memset(&test, 0, sizeof(test));

	test.rel100_a = REL100_ENABLED;
	test.rel100_b = REL100_ENABLED;
	test.conn_action = CONN_ANSWER;

	err = sip_alloc(&test.sip, NULL, 32, 32, 32,
			"retest", exit_handler, NULL);
	if (err)
		goto out;

	(void)sa_set_str(&laddr, "127.0.0.1", 0);
	err = sip_transp_add(test.sip, SIP_TRANSP_UDP, &laddr);
	if (err)
		goto out;

	err = sip_transp_laddr(test.sip, &laddr, SIP_TRANSP_UDP, NULL);
	if (err)
		goto out;

	port = sa_port(&laddr);

	err = sipsess_listen(&test.sock, test.sip, 32, conn_handler, &test);
	if (err)
		goto out;

	err = str_x64dup(&callid, rand_u64());
	if (err)
		goto out;

	/* Connect to "b" */
	(void)re_snprintf(to_uri, sizeof(to_uri), "sip:b@127.0.0.1:%u", port);
	err = sipsess_connect(&test.a, test.sock, to_uri, NULL,
			      "sip:a@127.0.0.1", "a", NULL, 0,
			      "application/sdp", NULL, NULL, false,
			      callid, desc_handler_a,
			      offer_handler_a, answer_handler_a, NULL,
			      estab_handler_a, NULL, NULL,
			      close_handler, &test, NULL);
	mem_deref(callid);
	TEST_ERR(err);

	err = re_main_timeout(200);
	TEST_ERR(err);

	if (test.err) {
		err = test.err;
		goto out;
	}

	/* okay here -- verify */
	ASSERT_TRUE(test.estab_a);
	ASSERT_TRUE(test.estab_b);
	ASSERT_TRUE(test.desc);
	ASSERT_TRUE(test.answr_a);
	ASSERT_TRUE(test.offer_b);
	ASSERT_TRUE(!test.offer_a);
	ASSERT_TRUE(!test.answr_b);

	/* test re-invite with wait for ACK */
	test.sdp_state = INITIAL;
	test.answ_action = ANSW_CANCEL;
	test.offer_action = OFFER_ANSW;
	err = make_sdp(&test.desc, sdp_a);
	TEST_ERR(err);
	err = sipsess_modify(test.a, test.desc);
	TEST_ERR(err);
	test.desc = mem_deref(test.desc);

	err = re_main_timeout(200);
	TEST_ERR(err);

	if (test.err) {
		err = test.err;
		goto out;
	}

	ASSERT_TRUE(test.ack_b);
	ASSERT_TRUE(!sipsess_ack_pending(test.a));
	ASSERT_TRUE(!sipsess_ack_pending(test.b));
	ASSERT_TRUE(test.sdp_state == ANSWER_RECEIVED);

	/* Hang up with a re-INVITE pending. */
	err = sipsess_set_close_headers(test.a,
					"Reason: Q.850;cause=16\r\n");
	TEST_ERR(err);
	err = make_sdp(&test.desc, sdp_a);
	TEST_ERR(err);
	test.answr_a = false;
	err = sipsess_modify(test.a, test.desc);
	test.desc = mem_deref(test.desc);
	TEST_ERR(err);
	test.a = mem_deref(test.a);

	err = re_main_timeout(200);
	TEST_ERR(err);

	ASSERT_EQ(ECONNRESET, test.err);
	ASSERT_TRUE(!test.answr_a);
	ASSERT_TRUE(!sipsess_ack_pending(test.b));
	TEST_STRCMP("Q.850;cause=16", 14,
		    test.close_reason, str_len(test.close_reason));

 out:
	test.a = mem_deref(test.a);
	test.b = mem_deref(test.b);

	sipsess_close_all(test.sock);
	test.sock = mem_deref(test.sock);

	sip_close(test.sip, false);
	test.sip = mem_deref(test.sip);

	return err;
}


int test_sipsess_reject(void)
{
	struct test test;
	struct sa laddr;
	char to_uri[256];
	int err;
	uint16_t port;
	char *callid;

	memset(&test, 0, sizeof(test));

	test.rel100_a = REL100_DISABLED;
	test.rel100_b = REL100_DISABLED;
	test.conn_action = CONN_BUSY;

	err = sip_alloc(&test.sip, NULL, 32, 32, 32,
			"retest", exit_handler, NULL);
	TEST_ERR(err);

	(void)sa_set_str(&laddr, "127.0.0.1", 0);
	err = sip_transp_add(test.sip, SIP_TRANSP_UDP, &laddr);
	TEST_ERR(err);

	err = sip_transp_laddr(test.sip, &laddr, SIP_TRANSP_UDP, NULL);
	TEST_ERR(err);

	port = sa_port(&laddr);

	err = sipsess_listen(&test.sock, test.sip, 32, conn_handler, &test);
	TEST_ERR(err);

	err = str_x64dup(&callid, rand_u64());
	TEST_ERR(err);

	/* Connect to "b" */
	(void)re_snprintf(to_uri, sizeof(to_uri), "sip:b@127.0.0.1:%u", port);
	err = sipsess_connect(&test.a, test.sock, to_uri, NULL,
			      "sip:a@127.0.0.1", "a", NULL, 0,
			      "application/sdp", NULL, NULL, false,
			      callid, desc_handler,
			      offer_handler_a, answer_handler_a, NULL,
			      estab_handler_a, NULL, NULL,
			      close_handler, &test, NULL);
	mem_deref(callid);
	TEST_ERR(err);

	err = re_main_timeout(200);
	TEST_ERR(err);

	/* okay here -- verify */
	ASSERT_TRUE(test.err == EBUSY);
	ASSERT_TRUE(!test.estab_a);
	ASSERT_TRUE(!test.estab_b);
	ASSERT_TRUE(test.desc);
	ASSERT_TRUE(!test.answr_a);
	ASSERT_TRUE(!test.offer_b);

out:
	test.a = mem_deref(test.a);
	test.b = mem_deref(test.b);

	sipsess_close_all(test.sock);
	test.sock = mem_deref(test.sock);

	sip_close(test.sip, false);
	test.sip = mem_deref(test.sip);

	return err;
}


int test_sipsess_blind_transfer(void)
{
	struct test test;
	struct sa laddr, altaddr;
	char to_uri[256];
	int err;
	uint16_t port;
	char *callid;

	memset(&test, 0, sizeof(test));

	test.rel100_a = REL100_ENABLED;
	test.rel100_b = REL100_ENABLED;
	test.conn_action = CONN_ANSWER;

	err = sip_alloc(&test.sip, NULL, 32, 32, 32,
			"retest", exit_handler, NULL);
	TEST_ERR(err);

	(void)sa_set_str(&laddr, "127.0.0.1", 0);
	err = sip_transp_add(test.sip, SIP_TRANSP_UDP, &laddr);
	TEST_ERR(err);

	err = sip_transp_laddr(test.sip, &laddr, SIP_TRANSP_UDP, NULL);
	TEST_ERR(err);

	port = sa_port(&laddr);

	err = sipsess_listen(&test.sock, test.sip, 32, conn_transfer_handler,
		&test);
	TEST_ERR(err);

	(void)sa_set_str(&altaddr, "127.0.0.1", 0);
	err = sip_transp_add(test.sip, SIP_TRANSP_UDP, &altaddr);
	TEST_ERR(err);

	err = sip_transp_laddr(test.sip, &altaddr, SIP_TRANSP_UDP, NULL);
	TEST_ERR(err);

	test.altaddr_port = sa_port(&altaddr);

	err = str_x64dup(&callid, rand_u64());
	if (err)
		goto out;

	/* Connect to "b" */
	(void)re_snprintf(to_uri, sizeof(to_uri), "sip:b@127.0.0.1:%u", port);
	err = sipsess_connect(&test.a, test.sock, to_uri, NULL,
			      "sip:a@127.0.0.1", "a", NULL, 0,
			      "application/sdp", NULL, NULL, false,
			      callid, desc_handler_a,
			      offer_handler_a, answer_handler_a, NULL,
			      estab_handler_a, NULL, NULL,
			      close_handler, &test, NULL);
	mem_deref(callid);
	TEST_ERR(err);

	test.blind_transfer = true;

	err = re_main_timeout(200);
	TEST_ERR(err);

	if (test.err) {
		err = test.err;
		TEST_ERR(err);
	}

	/* okay here -- verify */
	ASSERT_TRUE(test.blind_transfer);
	ASSERT_TRUE(test.estab_a);
	ASSERT_TRUE(test.estab_b);
	ASSERT_TRUE(test.desc);
	ASSERT_TRUE(test.answr_a);
	ASSERT_TRUE(test.offer_b);
	ASSERT_TRUE(!test.offer_a);
	ASSERT_TRUE(!test.answr_b);

 out:
	test.a = mem_deref(test.a);
	test.b = mem_deref(test.b);

	sipsess_close_all(test.sock);
	test.sock = mem_deref(test.sock);

	sip_close(test.sip, false);
	test.sip = mem_deref(test.sip);

	return err;
}


static int test_sipsess_redirect_base(bool route, bool early)
{
	struct test test;
	struct sa laddr, altaddr;
	const char *routev[1];
	char to_uri[256];
	int err;
	uint16_t port;
	char *callid;

	memset(&test, 0, sizeof(test));

	test.rel100_a = REL100_ENABLED;
	test.rel100_b = REL100_ENABLED;
	test.conn_action = CONN_ANSWER;
	test.redirect_early = early;

	err = sip_alloc(&test.sip, NULL, 32, 32, 32,
			"retest", exit_handler, NULL);
	TEST_ERR(err);

	(void)sa_set_str(&laddr, "127.0.0.1", 0);
	err = sip_transp_add(test.sip, SIP_TRANSP_UDP, &laddr);
	TEST_ERR(err);

	err = sip_transp_laddr(test.sip, &laddr, SIP_TRANSP_UDP, NULL);
	TEST_ERR(err);

	port = sa_port(&laddr);

	err = sipsess_listen(&test.sock, test.sip, 32, conn_redirect_handler,
		&test);
	TEST_ERR(err);

	(void)sa_set_str(&altaddr, "127.0.0.1", 0);
	err = sip_transp_add(test.sip, SIP_TRANSP_UDP, &altaddr);
	TEST_ERR(err);

	err = sip_transp_laddr(test.sip, &altaddr, SIP_TRANSP_UDP, NULL);
	TEST_ERR(err);

	test.altaddr_port = sa_port(&altaddr);

	err = str_x64dup(&callid, rand_u64());
	if (err)
		goto out;

	/* Connect to "b" */
	(void)re_snprintf(to_uri, sizeof(to_uri), "sip:b@127.0.0.1:%u", port);
	routev[0] = to_uri;
	err = sipsess_connect(&test.a, test.sock, to_uri, NULL,
			      "sip:a@127.0.0.1", "a", routev, route ? 1 : 0,
			      "application/sdp", NULL, NULL, false,
			      callid, desc_handler_a,
			      offer_handler_a, answer_handler_a, NULL,
			      estab_handler_a, NULL, NULL,
			      close_redirect_handler, &test, NULL);
	mem_deref(callid);
	TEST_ERR(err);

	err = re_main_timeout(200);
	TEST_ERR(err);

	if (test.err) {
		err = test.err;
		TEST_ERR(err);
	}

	/* okay here -- verify */
	ASSERT_TRUE(test.redirected);
	ASSERT_EQ(early, test.redirect_closed);
	if (early) {
		ASSERT_TRUE(!test.estab_a);
		ASSERT_TRUE(!test.offer_b);
		goto out;
	}

	ASSERT_TRUE(test.estab_a);
	ASSERT_TRUE(test.estab_b);
	ASSERT_TRUE(test.desc);
	ASSERT_TRUE(test.answr_a);
	ASSERT_TRUE(test.offer_b);
	ASSERT_TRUE(!test.offer_a);
	ASSERT_TRUE(!test.answr_b);

 out:
	test.a = mem_deref(test.a);
	test.b = mem_deref(test.b);

	sipsess_close_all(test.sock);
	test.sock = mem_deref(test.sock);

	sip_close(test.sip, false);
	test.sip = mem_deref(test.sip);

	return err;
}


int test_sipsess_redirect(void)
{
	int err;

	err = test_sipsess_redirect_base(false, false);
	TEST_ERR(err);

	err = test_sipsess_redirect_base(true, false);
	TEST_ERR(err);

	/* A 3xx in an early dialog is not followed, but closes the session */
	err = test_sipsess_redirect_base(false, true);
	TEST_ERR(err);

 out:
	return err;
}

int test_sipsess_100rel_caller_require(void)
{
	struct test test;
	struct sa laddr;
	char to_uri[256];
	int err;
	uint16_t port;
	char *callid;

	memset(&test, 0, sizeof(test));

	test.rel100_a = REL100_REQUIRED;
	test.rel100_b = REL100_ENABLED;
	test.conn_action = CONN_PROGRESS;
	test.prack_action = send_answer_b;

	err = sip_alloc(&test.sip, NULL, 32, 32, 32,
			"retest", exit_handler, NULL);
	TEST_ERR(err);

	(void)sa_set_str(&laddr, "127.0.0.1", 0);
	err = sip_transp_add(test.sip, SIP_TRANSP_UDP, &laddr);
	TEST_ERR(err);

	err = sip_transp_laddr(test.sip, &laddr, SIP_TRANSP_UDP, NULL);
	TEST_ERR(err);

	port = sa_port(&laddr);

	err = sipsess_listen(&test.sock, test.sip, 32, conn_handler,
			     &test);
	TEST_ERR(err);

	err = str_x64dup(&callid, rand_u64());
	TEST_ERR(err);

	/* Connect to "b" */
	(void)re_snprintf(to_uri, sizeof(to_uri), "sip:b@127.0.0.1:%u", port);
	err = sipsess_connect(&test.a, test.sock, to_uri, NULL,
			      "sip:a@127.0.0.1", "a", NULL, 0,
			      "application/sdp", NULL, NULL, false,
			      callid, desc_handler_a,
			      offer_handler_a, answer_handler_a,
			      progr_handler_a, estab_handler_a, NULL,
			      NULL, close_handler, &test,
			      "Require: 100rel\r\n");
	mem_deref(callid);
	TEST_ERR(err);

	err = re_main_timeout(200);
	TEST_ERR(err);

	if (test.err) {
		err = test.err;
		TEST_ERR(err);
	}

	/* okay here -- verify */
	ASSERT_TRUE(test.estab_a);
	ASSERT_TRUE(test.estab_b);
	ASSERT_TRUE(test.desc);
	ASSERT_TRUE(test.offer_b);
	ASSERT_TRUE(!test.answr_b);
	ASSERT_TRUE(test.progr_a);
	ASSERT_TRUE(test.rel100_state_b & REL100_REQUIRE);
	ASSERT_TRUE((test.rel100_state_b & REL100_SUPPORTED) == 0);
	ASSERT_TRUE(test.sdp_state == EARLY_CONFIRMED);

out:
	tmr_cancel(&test.ans_tmr);
	test.a = mem_deref(test.a);
	test.b = mem_deref(test.b);

	sipsess_close_all(test.sock);
	test.sock = mem_deref(test.sock);

	sip_close(test.sip, false);
	test.sip = mem_deref(test.sip);

	mem_deref(test.desc);

	return err;
}


static bool prack_retry_handler(const struct sip_msg *msg, void *arg)
{
	int err;
	struct test *test = arg;

	if (pl_strcmp(&msg->met, "PRACK"))
		return false;

	if (++test->prack_cnt > 1)
		return false;

	err = sip_replyf(test->sip, msg, 500, "Server Internal Error",
			 "Retry-After: 0\r\n"
			 "Content-Length: 0\r\n\r\n");
	if (err)
		abort_test(test, err);

	return true;
}


static int sipsess_100rel_supported(bool retry_prack)
{
	struct test test;
	struct sa laddr;
	char to_uri[256];
	int err;
	uint16_t port;
	char *callid;
	struct sip_lsnr *lsnr = NULL;

	memset(&test, 0, sizeof(test));

	test.rel100_a = REL100_ENABLED;
	test.rel100_b = REL100_ENABLED;
	test.conn_action = CONN_PROGRESS;
	test.prack_action = send_answer_b;

	err = sip_alloc(&test.sip, NULL, 32, 32, 32,
			"retest", exit_handler, NULL);
	TEST_ERR(err);

	(void)sa_set_str(&laddr, "127.0.0.1", 0);
	err = sip_transp_add(test.sip, SIP_TRANSP_UDP, &laddr);
	TEST_ERR(err);

	err = sip_transp_laddr(test.sip, &laddr, SIP_TRANSP_UDP, NULL);
	TEST_ERR(err);

	port = sa_port(&laddr);

	if (retry_prack) {
		err = sip_listen(&lsnr, test.sip, true, prack_retry_handler,
				 &test);
		TEST_ERR(err);
	}

	err = sipsess_listen(&test.sock, test.sip, 32, conn_handler,
			     &test);
	TEST_ERR(err);

	err = str_x64dup(&callid, rand_u64());
	TEST_ERR(err);

	/* Connect to "b" */
	(void)re_snprintf(to_uri, sizeof(to_uri), "sip:b@127.0.0.1:%u", port);
	err = sipsess_connect(&test.a, test.sock, to_uri, NULL,
			      "sip:a@127.0.0.1", "a", NULL, 0,
			      "application/sdp", NULL, NULL, false,
			      callid, desc_handler_a,
			      offer_handler_a, answer_handler_a,
			      progr_handler_a, estab_handler_a, NULL,
			      NULL, close_handler, &test,
			      "Supported: 100rel\r\n");
	mem_deref(callid);
	TEST_ERR(err);

	err = re_main_timeout(200);
	TEST_ERR(err);

	if (test.err) {
		err = test.err;
		TEST_ERR(err);
	}

	/* okay here -- verify */
	ASSERT_TRUE(test.estab_a);
	ASSERT_TRUE(test.estab_b);
	ASSERT_TRUE(test.desc);
	ASSERT_TRUE(test.answr_a);
	ASSERT_TRUE(!test.offer_a);
	ASSERT_TRUE(test.offer_b);
	ASSERT_TRUE(!test.answr_b);
	ASSERT_TRUE(test.progr_a);
	ASSERT_TRUE(test.rel100_state_b & REL100_SUPPORTED);
	ASSERT_TRUE((test.rel100_state_b & REL100_REQUIRE) == 0);
	ASSERT_TRUE(test.sdp_state == EARLY_CONFIRMED);
	if (retry_prack)
		ASSERT_EQ(2, test.prack_cnt);

out:
	tmr_cancel(&test.ans_tmr);
	mem_deref(lsnr);
	test.a = mem_deref(test.a);
	test.b = mem_deref(test.b);

	sipsess_close_all(test.sock);
	test.sock = mem_deref(test.sock);

	sip_close(test.sip, false);
	test.sip = mem_deref(test.sip);

	mem_deref(test.desc);

	return err;
}


int test_sipsess_100rel_supported(void)
{
	return sipsess_100rel_supported(false);
}


int test_sipsess_100rel_prack_retry(void)
{
	return sipsess_100rel_supported(true);
}


int test_sipsess_100rel_answer_not_allowed(void)
{
	struct test test;
	struct sa laddr;
	char to_uri[256];
	int err;
	uint16_t port;
	char *callid;

	memset(&test, 0, sizeof(test));

	test.rel100_a = REL100_ENABLED;
	test.rel100_b = REL100_ENABLED;
	test.conn_action = CONN_PROGR_ANS;
	test.answ_ret_code = EAGAIN;
	test.prack_action = send_answer_b;

	err = sip_alloc(&test.sip, NULL, 32, 32, 32,
			"retest", exit_handler, NULL);
	TEST_ERR(err);

	(void)sa_set_str(&laddr, "127.0.0.1", 0);
	err = sip_transp_add(test.sip, SIP_TRANSP_UDP, &laddr);
	TEST_ERR(err);

	err = sip_transp_laddr(test.sip, &laddr, SIP_TRANSP_UDP, NULL);
	TEST_ERR(err);

	port = sa_port(&laddr);

	err = sipsess_listen(&test.sock, test.sip, 32, conn_handler, &test);
	TEST_ERR(err);

	err = str_x64dup(&callid, rand_u64());
	TEST_ERR(err);

	/* Connect to "b" */
	(void)re_snprintf(to_uri, sizeof(to_uri), "sip:b@127.0.0.1:%u", port);
	err = sipsess_connect(&test.a, test.sock, to_uri, NULL,
			      "sip:a@127.0.0.1", "a", NULL, 0,
			      "application/sdp", NULL, NULL, false,
			      callid, desc_handler_a,
			      offer_handler_a, answer_handler_a,
			      progr_handler_a, estab_handler_a, NULL,
			      NULL, close_handler, &test,
			      "Supported: 100rel\r\n");
	mem_deref(callid);
	TEST_ERR(err);

	err = re_main_timeout(200);
	TEST_ERR(err);
	if (test.err) {
		err = test.err;
		TEST_ERR(err);
	}

	TEST_ERR(test.progr_ret_code);
	ASSERT_TRUE(test.answ_ret_code == EAGAIN);

	/* okay here -- verify */
	ASSERT_TRUE(test.estab_a);
	ASSERT_TRUE(test.estab_b);
	ASSERT_TRUE(test.progr_a);
	ASSERT_TRUE(test.rel100_state_b & REL100_SUPPORTED);
	ASSERT_TRUE((test.rel100_state_b & REL100_REQUIRE) == 0);

out:
	tmr_cancel(&test.ans_tmr);
	test.a = mem_deref(test.a);
	test.b = mem_deref(test.b);

	sipsess_close_all(test.sock);
	test.sock = mem_deref(test.sock);

	sip_close(test.sip, false);
	test.sip = mem_deref(test.sip);

	return err;
}


int test_sipsess_100rel_420(void)
{
	struct test test;
	struct sa laddr;
	char to_uri[256];
	int err;
	uint16_t port;
	char *callid;

	memset(&test, 0, sizeof(test));

	test.rel100_a = REL100_REQUIRED;
	test.rel100_b = REL100_DISABLED;
	test.conn_action = CONN_PROGRESS;
	test.progr_ret_code = -1;

	err = sip_alloc(&test.sip, NULL, 32, 32, 32,
			"retest", exit_handler, NULL);
	TEST_ERR(err);

	(void)sa_set_str(&laddr, "127.0.0.1", 0);
	err = sip_transp_add(test.sip, SIP_TRANSP_UDP, &laddr);
	TEST_ERR(err);

	err = sip_transp_laddr(test.sip, &laddr, SIP_TRANSP_UDP, NULL);
	TEST_ERR(err);

	port = sa_port(&laddr);

	err = sipsess_listen(&test.sock, test.sip, 32, conn_handler,
			     &test);
	TEST_ERR(err);

	err = str_x64dup(&callid, rand_u64());
	TEST_ERR(err);

	/* Connect to "b" */
	(void)re_snprintf(to_uri, sizeof(to_uri), "sip:b@127.0.0.1:%u", port);
	err = sipsess_connect(&test.a, test.sock, to_uri, NULL,
			      "sip:a@127.0.0.1", "a", NULL, 0,
			      "application/sdp", NULL, NULL, false,
			      callid, desc_handler,
			      offer_handler_a, answer_handler_a, NULL,
			      estab_handler_a, NULL, NULL,
			      close_handler, &test,
			      "Require: 100rel\r\n");
	mem_deref(callid);
	TEST_ERR(err);

	err = re_main_timeout(200);
	TEST_ERR(err);
	ASSERT_TRUE(test.err == EPROTO);

	/* okay here -- verify */
	ASSERT_TRUE(!test.b);
	ASSERT_TRUE(!test.estab_a);
	ASSERT_TRUE(!test.estab_b);
	ASSERT_TRUE(test.desc);

out:
	tmr_cancel(&test.ans_tmr);
	test.a = mem_deref(test.a);
	test.b = mem_deref(test.b);

	sipsess_close_all(test.sock);
	test.sock = mem_deref(test.sock);

	sip_close(test.sip, false);
	test.sip = mem_deref(test.sip);

	return err;
}


int test_sipsess_100rel_421(void)
{
	struct test test;
	struct sa laddr;
	char to_uri[256];
	int err;
	uint16_t port;
	char *callid;

	memset(&test, 0, sizeof(test));

	test.rel100_a = REL100_DISABLED;
	test.rel100_b = REL100_REQUIRED;
	test.conn_action = CONN_PROGRESS;
	test.progr_ret_code = -1;

	err = sip_alloc(&test.sip, NULL, 32, 32, 32,
			"retest", exit_handler, NULL);
	TEST_ERR(err);

	(void)sa_set_str(&laddr, "127.0.0.1", 0);
	err = sip_transp_add(test.sip, SIP_TRANSP_UDP, &laddr);
	TEST_ERR(err);

	err = sip_transp_laddr(test.sip, &laddr, SIP_TRANSP_UDP, NULL);
	TEST_ERR(err);

	port = sa_port(&laddr);

	err = sipsess_listen(&test.sock, test.sip, 32, conn_handler,
			     &test);
	TEST_ERR(err);

	err = str_x64dup(&callid, rand_u64());
	TEST_ERR(err);

	/* Connect to "b" */
	(void)re_snprintf(to_uri, sizeof(to_uri), "sip:b@127.0.0.1:%u", port);
	err = sipsess_connect(&test.a, test.sock, to_uri, NULL,
			      "sip:a@127.0.0.1", "a", NULL, 0,
			      "application/sdp", NULL, NULL, false,
			      callid, desc_handler,
			      offer_handler_a, answer_handler_a, NULL,
			      estab_handler_a, NULL, NULL,
			      close_handler, &test, NULL);
	mem_deref(callid);
	TEST_ERR(err);

	err = re_main_timeout(200);
	TEST_ERR(err);
	ASSERT_TRUE(test.err == EPROTO);

	/* okay here -- verify */
	ASSERT_TRUE(!test.b);
	ASSERT_TRUE(!test.estab_a);
	ASSERT_TRUE(!test.estab_b);
	ASSERT_TRUE(test.desc);

out:
	tmr_cancel(&test.ans_tmr);
	test.a = mem_deref(test.a);
	test.b = mem_deref(test.b);

	sipsess_close_all(test.sock);
	test.sock = mem_deref(test.sock);

	sip_close(test.sip, false);
	test.sip = mem_deref(test.sip);

	return err;
}


int test_sipsess_update_uac(void)
{
	struct test test;
	struct sa laddr;
	char to_uri[256];
	struct mbuf *desc_a = NULL;
	int err;
	uint16_t port;
	char *callid;

	memset(&test, 0, sizeof(test));

	test.rel100_a = REL100_ENABLED;
	test.rel100_b = REL100_ENABLED;
	test.conn_action = CONN_PROGRESS;
	test.prack_action = send_update_a;

	err = sip_alloc(&test.sip, NULL, 32, 32, 32,
			"retest", exit_handler, NULL);
	TEST_ERR(err);

	(void)sa_set_str(&laddr, "127.0.0.1", 0);
	err = sip_transp_add(test.sip, SIP_TRANSP_UDP, &laddr);
	TEST_ERR(err);

	err = sip_transp_laddr(test.sip, &laddr, SIP_TRANSP_UDP, NULL);
	TEST_ERR(err);

	port = sa_port(&laddr);

	err = sipsess_listen(&test.sock, test.sip, 32, conn_handler,
			     &test);
	TEST_ERR(err);

	err = str_x64dup(&callid, rand_u64());
	TEST_ERR(err);

	/* Connect to "b" */
	(void)re_snprintf(to_uri, sizeof(to_uri), "sip:b@127.0.0.1:%u", port);
	err = sipsess_connect(&test.a, test.sock, to_uri, NULL,
			      "sip:a@127.0.0.1", "a", NULL, 0,
			      "application/sdp", NULL, NULL, false,
			      callid, desc_handler_a,
			      offer_handler_a, answer_handler_a,
			      progr_handler_a, estab_handler_a, NULL,
			      NULL, close_handler, &test,
			      "Supported: 100rel\r\n");
	mem_deref(callid);
	TEST_ERR(err);

	err = re_main_timeout(200);
	TEST_ERR(err);

	if (test.err) {
		err = test.err;
		TEST_ERR(err);
	}

	/* okay here -- verify */
	ASSERT_TRUE(test.estab_a);
	ASSERT_TRUE(test.estab_b);
	ASSERT_TRUE(test.answr_a);
	ASSERT_TRUE(!test.answr_b);
	ASSERT_TRUE(!test.offer_a);
	ASSERT_TRUE(test.offer_b);
	ASSERT_TRUE(test.progr_a);
	ASSERT_TRUE(test.upd_b);
	ASSERT_TRUE(!test.upd_a);

out:
	tmr_cancel(&test.ans_tmr);
	test.a = mem_deref(test.a);
	test.b = mem_deref(test.b);

	sipsess_close_all(test.sock);
	test.sock = mem_deref(test.sock);

	sip_close(test.sip, false);
	test.sip = mem_deref(test.sip);

	mem_deref(desc_a);
	mem_deref(test.desc);

	return err;
}


int test_sipsess_update_uas(void)
{
	struct test test;
	struct sa laddr;
	char to_uri[256];
	struct mbuf *desc_a = NULL;
	int err;
	uint16_t port;
	char *callid;

	memset(&test, 0, sizeof(test));

	test.rel100_a = REL100_ENABLED;
	test.rel100_b = REL100_ENABLED;
	test.conn_action = CONN_PROGRESS;
	test.prack_action = send_update_b;

	err = sip_alloc(&test.sip, NULL, 32, 32, 32,
			"retest", exit_handler, NULL);
	TEST_ERR(err);

	(void)sa_set_str(&laddr, "127.0.0.1", 0);
	err = sip_transp_add(test.sip, SIP_TRANSP_UDP, &laddr);
	TEST_ERR(err);

	err = sip_transp_laddr(test.sip, &laddr, SIP_TRANSP_UDP, NULL);
	TEST_ERR(err);

	port = sa_port(&laddr);

	err = sipsess_listen(&test.sock, test.sip, 32, conn_handler,
			     &test);
	TEST_ERR(err);

	err = str_x64dup(&callid, rand_u64());
	TEST_ERR(err);

	/* Connect to "b" */
	(void)re_snprintf(to_uri, sizeof(to_uri), "sip:b@127.0.0.1:%u", port);
	err = sipsess_connect(&test.a, test.sock, to_uri, NULL,
			      "sip:a@127.0.0.1", "a", NULL, 0,
			      "application/sdp", NULL, NULL, false,
			      callid, desc_handler_a,
			      offer_handler_a, answer_handler_a,
			      progr_handler_a, estab_handler_a, NULL,
			      NULL, close_handler, &test,
			      "Supported: 100rel\r\n");
	mem_deref(callid);
	TEST_ERR(err);

	err = re_main_timeout(200);
	TEST_ERR(err);

	if (test.err) {
		err = test.err;
		TEST_ERR(err);
	}

	/* okay here -- verify */
	ASSERT_TRUE(test.estab_a);
	ASSERT_TRUE(test.estab_b);
	ASSERT_TRUE(test.answr_a);
	ASSERT_TRUE(test.answr_b);
	ASSERT_TRUE(test.offer_a);
	ASSERT_TRUE(test.offer_b);
	ASSERT_TRUE(test.progr_a);
	ASSERT_TRUE(test.upd_a);
	ASSERT_TRUE(!test.upd_b);

out:
	tmr_cancel(&test.ans_tmr);
	test.a = mem_deref(test.a);
	test.b = mem_deref(test.b);

	sipsess_close_all(test.sock);
	test.sock = mem_deref(test.sock);

	sip_close(test.sip, false);
	test.sip = mem_deref(test.sip);

	mem_deref(desc_a);
	mem_deref(test.desc);

	return err;
}


int test_sipsess_update_no_sdp(void)
{
	struct test test;
	struct sa laddr;
	char to_uri[256];
	struct mbuf *desc_a = NULL;
	int err;
	uint16_t port;
	char *callid;

	memset(&test, 0, sizeof(test));

	test.rel100_a = REL100_DISABLED;
	test.rel100_b = REL100_DISABLED;
	test.conn_action = CONN_PROGR_UPD;

	err = sip_alloc(&test.sip, NULL, 32, 32, 32,
			"retest", exit_handler, NULL);
	TEST_ERR(err);

	(void)sa_set_str(&laddr, "127.0.0.1", 0);
	err = sip_transp_add(test.sip, SIP_TRANSP_UDP, &laddr);
	TEST_ERR(err);

	err = sip_transp_laddr(test.sip, &laddr, SIP_TRANSP_UDP, NULL);
	TEST_ERR(err);

	port = sa_port(&laddr);

	err = sipsess_listen(&test.sock, test.sip, 32, conn_handler,
			     &test);
	TEST_ERR(err);

	err = str_x64dup(&callid, rand_u64());
	TEST_ERR(err);

	/* Connect to "b" */
	(void)re_snprintf(to_uri, sizeof(to_uri), "sip:b@127.0.0.1:%u", port);
	err = sipsess_connect(&test.a, test.sock, to_uri, NULL,
			      "sip:a@127.0.0.1", "a", NULL, 0,
			      "application/sdp", NULL, NULL, false,
			      callid, desc_handler_a,
			      offer_handler_a, answer_handler_a,
			      progr_handler_a, estab_handler_a, NULL,
			      NULL, close_handler, &test, NULL);
	mem_deref(callid);
	TEST_ERR(err);

	err = re_main_timeout(200);
	TEST_ERR(err);

	if (test.err) {
		err = test.err;
		TEST_ERR(err);
	}

	/* okay here -- verify */
	ASSERT_TRUE(test.estab_a);
	ASSERT_TRUE(test.estab_b);
	ASSERT_TRUE(test.answr_a);
	ASSERT_TRUE(test.answr_b);
	ASSERT_TRUE(!test.offer_a);
	ASSERT_TRUE(test.offer_b);
	ASSERT_TRUE(test.progr_a);

out:
	tmr_cancel(&test.ans_tmr);
	test.a = mem_deref(test.a);
	test.b = mem_deref(test.b);

	sipsess_close_all(test.sock);
	test.sock = mem_deref(test.sock);

	sip_close(test.sip, false);
	test.sip = mem_deref(test.sip);

	mem_deref(desc_a);
	mem_deref(test.desc);

	return err;
}
