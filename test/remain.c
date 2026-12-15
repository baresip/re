/**
 * @file remain.c Testcode for re main loop
 *
 * Copyright (C) 2010 Creytiv.com
 */

#include <string.h>
#include <re.h>
#include "test.h"


#define DEBUG_MODULE "remain"
#define DEBUG_LEVEL 5
#include <re_dbg.h>


struct data {
	thrd_t tid;
	mtx_t *mutex;
	bool thread_started;
	bool thread_exited;
	unsigned tmr_called;
	int err;
};


static void tmr_handler(void *arg)
{
	struct data *data = arg;
	int err = 0;

	mtx_lock(data->mutex);

	/* verify that timer is called from the new thread */
	TEST_ASSERT(0 != thrd_equal(data->tid, thrd_current()));

	++data->tmr_called;

 out:
	if (err)
		data->err = err;

	mtx_unlock(data->mutex);

	/* Stop re_main loop */
	re_cancel();
}


static int thread_handler(void *arg)
{
	struct data *data = arg;
	struct tmr tmr;
	int err;

	data->thread_started = true;

	tmr_init(&tmr);

	/* Add a worker thread for this thread */
	err = re_thread_init();
	if (err) {
		DEBUG_WARNING("re thread init: %m\n", err);
		data->err = err;
		return err;
	}

#ifndef WIN32
	err = fd_setsize(-1);
	TEST_ERR(err);
#endif
	err = re_thread_init();
	ASSERT_TRUE(err == 0 || err == EALREADY);

	tmr_start(&tmr, 1, tmr_handler, data);

	/* run the main loop now */
	err = re_main(NULL);

out:
	if (err)
		data->err = err;
	tmr_cancel(&tmr);

	tmr_debug();

	/* Remove the worker thread for this thread */
	re_thread_close();

	data->thread_exited = true;

	return err;
}


static int test_remain_thread(void)
{
	struct data data = { 0 };
	int err;

	err = mutex_alloc(&data.mutex);
	if (err)
		return err;

	err = thread_create_name(&data.tid, "remain", thread_handler, &data);
	TEST_ERR(err);

	/* wait for timer to be called */
	for (size_t i=0; i<500; i++) {
		mtx_lock(data.mutex);

		if (data.tmr_called || data.err) {
			mtx_unlock(data.mutex);
			break;
		}

		mtx_unlock(data.mutex);

		sys_msleep(1);
	}

	data.mutex = mem_deref(data.mutex);

	/* wait for thread to end */
	thrd_join(data.tid, NULL);

	if (data.err)
		return data.err;

	TEST_ASSERT(data.thread_started);
	TEST_ASSERT(data.thread_exited);
	TEST_EQUALS(1, data.tmr_called);
	TEST_EQUALS(0, data.err);

 out:
	mem_deref(data.mutex);
	return err;
}


#ifdef WIN32
struct notsock {
	struct re_fhs *fhs;
	struct tmr tmr;
	re_sock_t fd;
	thrd_t tid;
	bool thread;
	RE_ATOMIC bool done;
	int err;
};


static void fd_handler(int flags, void *arg)
{
	(void)flags;
	(void)arg;
}


static void misuse_handler(void *arg)
{
	struct notsock *data = arg;

	/* closed without fd_close(), select() fails on every call */
	(void)closesocket(data->fd);
	data->fd = RE_BAD_SOCK;
}


/**
 * A socket closed without fd_close() must end re_main() instead of
 * a busy loop
 */
static int test_remain_notsock_misuse(void)
{
	struct notsock data = { 0 };
	int err;

	tmr_init(&data.tmr);

	data.fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
	TEST_ASSERT(data.fd != RE_BAD_SOCK);

	err = fd_listen(&data.fhs, data.fd, FD_READ, fd_handler, NULL);
	TEST_ERR(err);

	tmr_start(&data.tmr, 1, misuse_handler, &data);

	err = re_main(NULL);
	TEST_EQUALS(WSAENOTSOCK, err);
	err = 0;

 out:
	tmr_cancel(&data.tmr);
	data.fhs = fd_close(data.fhs);
	if (data.fd != RE_BAD_SOCK)
		(void)closesocket(data.fd);

	return err;
}


static int close_thread(void *arg)
{
	struct notsock *data = arg;
	int err = 0;

	for (int i = 0; i < 500 && !re_atomic_rlx(&data->done); i++) {
		struct re_fhs *fhs = NULL;
		re_sock_t fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
		TEST_ASSERT(fd != RE_BAD_SOCK);

		re_thread_enter();
		err = fd_listen(&fhs, fd, FD_READ, fd_handler, NULL);
		re_thread_leave();
		if (err) {
			(void)closesocket(fd);
			goto out;
		}

		/* let the main loop add it to its select() set */
		sys_msleep(2);

		re_thread_enter();
		fhs = fd_close(fhs);
		(void)closesocket(fd);
		re_thread_leave();
	}

 out:
	data->err = err;
	re_atomic_rlx_set(&data->done, true);

	return err;
}


static void busy_handler(void *arg)
{
	struct notsock *data = arg;

	if (re_atomic_rlx(&data->done)) {
		re_cancel();
		return;
	}

	/* hold the lock, so the other thread waits for select() */
	sys_usleep(500);
	tmr_start(&data->tmr, 1, busy_handler, data);
}


static void start_handler(void *arg)
{
	struct notsock *data = arg;
	int err;

	err = thread_create_name(&data->tid, "close", close_thread, data);
	if (err) {
		data->err = err;
		re_cancel();
		return;
	}

	data->thread = true;
	busy_handler(data);
}


/**
 * fd_close() and closesocket() from another thread while re_main() is
 * in select() must not end re_main()
 */
static int test_remain_notsock_thread(void)
{
	struct notsock data = { 0 };
	int err;

	tmr_init(&data.tmr);

	/* keep select() waiting, an empty set fails with WSAEINVAL */
	data.fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
	TEST_ASSERT(data.fd != RE_BAD_SOCK);

	err = fd_listen(&data.fhs, data.fd, FD_READ, fd_handler, NULL);
	TEST_ERR(err);

	tmr_start(&data.tmr, 0, start_handler, &data);

	err = re_main(NULL);

	re_atomic_rlx_set(&data.done, true);
	tmr_cancel(&data.tmr);
	if (data.thread)
		thrd_join(data.tid, NULL);

	TEST_ERR(err);
	TEST_ERR(data.err);

 out:
	data.fhs = fd_close(data.fhs);
	if (data.fd != RE_BAD_SOCK)
		(void)closesocket(data.fd);

	return err;
}
#endif


int test_remain(void)
{
	int err;

	err = test_remain_thread();
	TEST_ERR(err);

#ifdef WIN32
	err = test_remain_notsock_misuse();
	TEST_ERR(err);

	err = test_remain_notsock_thread();
	TEST_ERR(err);
#endif

 out:
	return err;
}
