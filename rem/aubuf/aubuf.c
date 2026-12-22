/**
 * @file aubuf.c  Audio Buffer
 *
 * Copyright (C) 2010 Creytiv.com
 */
#undef RE_TRACE_ENABLED
#if AUBUF_TRACE
#define RE_TRACE_ENABLED 1
#endif
#include <string.h>
#include <re.h>
#include <rem_au.h>
#include <rem_aulevel.h>
#include <rem_auframe.h>
#include <rem_aubuf.h>


#define AUBUF_DEBUG 0

enum { POOL_FRAMES = 25 };

/** Locked audio-buffer with almost zero-copy */
struct aubuf {
	struct list afl;
	struct mem_pool *pool;
	struct pl *id;          /**< Audio buffer Identifier                 */
	mtx_t *lock;
	size_t wish_sz;
	size_t cur_sz;
	size_t max_sz;
	size_t fill_sz;         /**< To fill size                            */
	size_t pkt_sz;          /**< Packet size                             */
	size_t wr_sz;           /**< Written size                            */
	bool started;
	bool trim;
	uint64_t ts;

	struct {
		size_t or;
		size_t ur;
		size_t trim;
	} stats;

	bool live;               /**< Live stream switch                     */
};


struct frame {
	struct le le;
	struct mbuf *mb;
	struct auframe af;
	struct mem_pool_entry *e;
};


static void frame_destructor(void *data)
{
	struct frame *f = data;
	list_unlink(&f->le);
	mem_deref(f->mb);
}


static void aubuf_destructor(void *arg)
{
	struct aubuf *ab = arg;

	mem_deref(ab->lock);
	mem_deref(ab->id);
	mem_deref(ab->pool);
}


static void read_auframe(struct aubuf *ab, struct auframe *af)
{
	struct le *le = ab->afl.head;
	size_t sample_size = aufmt_sample_size(af->fmt);
	size_t sz = auframe_size(af);
	uint8_t *p = af->sampv;
	bool first = true;

	while (le) {
		struct frame *f = le->data;
		size_t n;

		le = le->next;

		n = min(mbuf_get_left(f->mb), sz);

		(void)mbuf_read_mem(f->mb, p, n);
		ab->cur_sz -= n;

		if (first) {
			af->id	      = f->af.id;
			af->srate     = f->af.srate;
			af->ch	      = f->af.ch;
			af->timestamp = f->af.timestamp;
			af->fmt       = f->af.fmt;
		}

		if (!mbuf_get_left(f->mb)) {
			mem_pool_release(ab->pool, f->e);
		}
		else if (af->srate && af->ch && sample_size) {

			f->af.timestamp +=
				auframe_bytes_to_timestamp(&f->af, n);
		}

		if (n == sz)
			break;

		p  += n;
		sz -= n;
		first = false;
	}
}


/**
 * Allocate a new audio buffer
 *
 * @param abp    Pointer to allocated audio buffer
 * @param min_sz Minimum buffer size
 * @param max_sz Maximum buffer size (0 for no max size)
 *
 * @return 0 for success, otherwise error code
 */
int aubuf_alloc(struct aubuf **abp, size_t min_sz, size_t max_sz)
{
	struct aubuf *ab;
	int err;

	if (!abp)
		return EINVAL;

	ab = mem_zalloc(sizeof(*ab), aubuf_destructor);
	if (!ab)
		return ENOMEM;

	err = mem_pool_alloc(&ab->pool, POOL_FRAMES, sizeof(struct frame),
			     frame_destructor);
	if (err)
		goto out;

	err = mutex_alloc(&ab->lock);
	if (err)
		goto out;

	ab->wish_sz = min_sz;
	ab->max_sz  = max_sz;
	ab->fill_sz = min_sz;
	ab->live    = true;
	ab->trim    = true;

 out:
	if (err)
		mem_deref(ab);
	else
		*abp = ab;

	return err;
}


/**
 * Set buffer id.
 *
 * @param ab  Audio buffer.
 * @param id  Identifier.
 */
void aubuf_set_id(struct aubuf *ab, struct pl *id)
{
	if (!ab)
		return;

	mtx_lock(ab->lock);
	ab->id = mem_ref(id);
	mtx_unlock(ab->lock);
}


/**
 * Sets the live stream flag on/off. If activated the audio buffer drops old
 * frames on the first read that is not filling, and on the first such read
 * after a flush (aubuf_resize() flushes), keeping at least `min_sz` bytes
 * and one read.
 * Default: `live` is true.
 *
 * @param ab   Audio buffer
 * @param live Live flag
 */
void aubuf_set_live(struct aubuf *ab, bool live)
{
	if (!ab)
		return;

	mtx_lock(ab->lock);
	ab->live = live;
	ab->trim = live && (ab->trim || !ab->started);
	mtx_unlock(ab->lock);
}


/**
 * Resize audio buffer (flushes aubuf)
 *
 * @param ab     Audio buffer
 * @param min_sz Minimum buffer size
 * @param max_sz Maximum buffer size (0 for no max size)
 *
 * @return 0 for success, otherwise error code
 */
int aubuf_resize(struct aubuf *ab, size_t min_sz, size_t max_sz)
{
	if (!ab)
		return EINVAL;

	mtx_lock(ab->lock);
	ab->wish_sz = min_sz;
	ab->max_sz  = max_sz;
	mtx_unlock(ab->lock);

	aubuf_flush(ab);

	return 0;
}


static bool frame_less_equal(struct le *le1, struct le *le2, void *arg)
{
	struct frame *frame1 = le1->data;
	struct frame *frame2 = le2->data;
	(void)arg;

	return frame1->af.timestamp <= frame2->af.timestamp;
}


/**
 * Append a PCM-buffer to the end of the audio buffer
 *
 * @param ab Audio buffer
 * @param mb Mbuffer with PCM samples
 * @param af Audio frame (optional)
 *
 * @return 0 for success, otherwise error code
 */
int aubuf_append_auframe(struct aubuf *ab, struct mbuf *mb,
			 const struct auframe *af)
{
	struct frame *f;
	size_t sz;

	if (!ab || !mb)
		return EINVAL;

	struct mem_pool_entry *e = mem_pool_borrow_extend(ab->pool);
	if (!e)
		return ENOMEM;

	f    = mem_pool_member(e);
	f->e = e;

	f->mb = mem_ref(mb);
	if (af)
		f->af = *af;

	sz = mbuf_get_left(mb);

	mtx_lock(ab->lock);
	ab->pkt_sz = sz;
	if (ab->fill_sz >= ab->pkt_sz)
		ab->fill_sz -= ab->pkt_sz;

	if (!f->af.timestamp && f->af.srate && f->af.ch) {
		f->af.timestamp =
			auframe_bytes_to_timestamp(&f->af, ab->wr_sz);
	}

	list_insert_sorted(&ab->afl, frame_less_equal, NULL, &f->le, f);
	ab->cur_sz += sz;
	ab->wr_sz += sz;

	if (ab->max_sz && ab->cur_sz > ab->max_sz) {
		++ab->stats.or;
		RE_TRACE_ID_INSTANT("aubuf", "overrun", ab->id);
		f = list_ledata(ab->afl.head);
		if (f) {
			ab->cur_sz -= mbuf_get_left(f->mb);
			mem_pool_release(ab->pool, f->e);
		}
	}

	mtx_unlock(ab->lock);
	return 0;
}


/**
 * Write PCM samples to the audio buffer
 *
 * @param ab Audio buffer
 * @param af Audio frame
 *
 * @return 0 for success, otherwise error code
 */
int aubuf_write_auframe(struct aubuf *ab, const struct auframe *af)
{
	struct mbuf *mb;
	size_t sz;
	size_t sample_size;
	int err;

	if (!ab || !af)
		return EINVAL;
	sample_size = aufmt_sample_size(af->fmt);
	if (sample_size)
		sz = af->sampc * aufmt_sample_size(af->fmt);
	else
		sz = af->sampc;

	mb = mbuf_alloc(sz);

	if (!mb)
		return ENOMEM;

	(void)mbuf_write_mem(mb, af->sampv, sz);
	mb->pos = 0;

	err = aubuf_append_auframe(ab, mb, af);

	mtx_lock(ab->lock);
	mem_deref(mb);
	mtx_unlock(ab->lock);

	return err;
}


/**
 * Read PCM samples from the audio buffer. If there is not enough data
 * in the audio buffer, silence will be read.
 *
 * @param ab Audio buffer
 * @param af Audio frame (af.sampv, af.sampc and af.fmt needed)
 */
void aubuf_read_auframe(struct aubuf *ab, struct auframe *af)
{
	size_t sz;
	size_t keep;
	size_t cur;
	bool filling;
	bool drop;

	if (!ab || !af)
		return;

	sz = auframe_size(af);

	mtx_lock(ab->lock);

	RE_TRACE_ID_INSTANT_I("aubuf", "cur_sz_ms",
			      auframe_bytes_to_ms(af, ab->cur_sz), ab->id);

	filling = ab->fill_sz > 0;
	if (filling || ab->cur_sz < sz) {
		memset(af->sampv, 0, sz);
		if (filling) {
			RE_TRACE_ID_INSTANT("aubuf", "filling", ab->id);
			goto out;
		}

		++ab->stats.ur;
		RE_TRACE_ID_INSTANT("aubuf", "underrun", ab->id);
		ab->fill_sz = ab->wish_sz;
	}

	drop = ab->trim && ab->wish_sz;
	keep = max(ab->wish_sz, sz);
	cur  = ab->cur_sz;
	while (drop) {
		struct frame *f = list_ledata(ab->afl.head);
		if (!f || ab->cur_sz - mbuf_get_left(f->mb) < keep)
			break;

		ab->cur_sz -= mbuf_get_left(f->mb);
		mem_pool_release(ab->pool, f->e);
	}

	if (ab->cur_sz < cur) {
		++ab->stats.trim;
		RE_TRACE_ID_INSTANT("aubuf", "trim", ab->id);
	}

	ab->started = true;
	ab->trim = false;
	read_auframe(ab, af);

 out:

	if (ab->fill_sz && ab->fill_sz < ab->pkt_sz) {
		if (ab->fill_sz >= sz)
			ab->fill_sz -= sz;
		else
			ab->fill_sz = 0;
	}

	mtx_unlock(ab->lock);
}


/**
 * Timed read PCM samples from the audio buffer. If there is not enough data
 * in the audio buffer, silence will be read.
 *
 * @param ab    Audio buffer
 * @param ptime Packet time in [ms]
 * @param p     Buffer where PCM samples are read into
 * @param sz    Number of bytes to read
 *
 * @note This does the same as aubuf_read() except that it also takes
 *       timing into consideration.
 *
 * @return 0 if valid PCM was read, ETIMEDOUT if no PCM is ready yet
 */
int aubuf_get(struct aubuf *ab, uint32_t ptime, uint8_t *p, size_t sz)
{
	uint64_t now;
	int err = 0;

	if (!ab || !ptime)
		return EINVAL;

	mtx_lock(ab->lock);

	now = tmr_jiffies();
	if (!ab->ts)
		ab->ts = now;

	if (now < ab->ts) {
		err = ETIMEDOUT;
		goto out;
	}

	ab->ts += ptime;

 out:
	mtx_unlock(ab->lock);

	if (!err)
		aubuf_read(ab, p, sz);

	return err;
}


/**
 * Flush the audio buffer
 *
 * @param ab Audio buffer
 */
void aubuf_flush(struct aubuf *ab)
{
	if (!ab)
		return;

	mtx_lock(ab->lock);

	list_clear(&ab->afl);
	mem_pool_flush(ab->pool);
	ab->fill_sz = ab->wish_sz;
	ab->trim    = ab->live;
	ab->cur_sz  = 0;
	ab->wr_sz   = 0;
	ab->ts      = 0;

	mtx_unlock(ab->lock);
}


/**
 * Audio buffer debug handler, use with fmt %H
 *
 * @param pf Print function
 * @param ab Audio buffer
 *
 * @return 0 if success, otherwise errorcode
 */
int aubuf_debug(struct re_printf *pf, const struct aubuf *ab)
{
	int err;

	if (!ab)
		return 0;

	mtx_lock(ab->lock);
	err  = re_hprintf(pf, "wish_sz=%zu cur_sz=%zu fill_sz=%zu",
			 ab->wish_sz, ab->cur_sz, ab->fill_sz);
	err |= re_hprintf(pf, " [overrun=%zu underrun=%zu trim=%zu]",
			  ab->stats.or, ab->stats.ur, ab->stats.trim);

	mtx_unlock(ab->lock);

	return err;
}


/**
 * Get the current number of bytes in the audio buffer
 *
 * @param ab Audio buffer
 *
 * @return Number of bytes in the audio buffer
 */
size_t aubuf_cur_size(const struct aubuf *ab)
{
	size_t sz;

	if (!ab)
		return 0;

	mtx_lock(ab->lock);
	sz = ab->cur_sz;
	mtx_unlock(ab->lock);

	return sz;
}


/**
 * Get the maximum number of bytes of the audio buffer
 *
 * @param ab Audio buffer
 *
 * @return Maximum number of bytes
 */
size_t aubuf_maxsz(const struct aubuf *ab)
{
	size_t sz;

	if (!ab)
		return 0;

	mtx_lock(ab->lock);
	sz = ab->max_sz;
	mtx_unlock(ab->lock);

	return sz;
}


/**
 * Returns true if the minimum size was reached and the read function returned
 * already the first real data
 *
 * @param ab Audio buffer
 *
 * @return True if reading was started
 */
bool aubuf_started(const struct aubuf *ab)
{
	bool started;

	if (!ab)
		return false;

	mtx_lock(ab->lock);
	started = ab->started;
	mtx_unlock(ab->lock);

	return started;
}


/**
 * Reorder aubuf by auframe->timestamp
 *
 * @param ab Audio buffer
 */
void aubuf_sort_auframe(struct aubuf *ab)
{
	if (!ab)
		return;

	list_sort(&ab->afl, frame_less_equal, NULL);
}
