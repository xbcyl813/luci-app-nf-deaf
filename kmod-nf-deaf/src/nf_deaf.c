#define pr_fmt(fmt) "%s: " fmt, __func__

#include "nf_deaf_compat.h"
#include <linux/bitfield.h>
#include <linux/debugfs.h>
#include <linux/minmax.h>
#include <linux/module.h>
#include <linux/netfilter_ipv4.h>
#include <linux/netfilter_ipv6.h>
#include <net/ip.h>
#include <net/ipv6.h>
#include <net/tcp.h>

/* 原版 (deaf_v1: 0xdeaf) 位定义 */
#define V1_MAGIC_MASK		GENMASK(31, 16)
#define V1_MAGIC_VAL		0xdeafU
#define V1_WR_ACKSEQ		BIT(15)
#define V1_WR_SEQ		BIT(14)
#define V1_WR_CHKSUM		BIT(13)
#define V1_REPEAT		GENMASK(12, 10)
#define V1_DELAY		GENMASK(9, 5)
#define V1_TTL			GENMASK(4, 0)

/* Fork 版 (dea_fork: 0xDEA) 位定义 */
#define V2_MAGIC_MASK		GENMASK(31, 20)
#define V2_MAGIC_VAL		0xdeaU
#define V2_WR_ACKSEQ		BIT(18)
#define V2_WR_SEQ		BIT(17)
#define V2_WR_CHKSUM		BIT(16)
#define V2_REPEAT		GENMASK(15, 13)
#define V2_DELAY		GENMASK(12, 8)
#define V2_TTL			GENMASK(7, 0)

enum nf_deaf_mode {
	NF_DEAF_MODE_NONE = 0,
	NF_DEAF_MODE_V1, /* 0xdeaf 原版兼容逻辑 */
	NF_DEAF_MODE_V2, /* 0xDEA fork 首选逻辑 */
};

struct nf_deaf_opts {
	enum nf_deaf_mode mode;
	bool corrupt_ackseq;
	bool corrupt_seq;
	bool corrupt_chksum;
	u32 repeat;
	unsigned long delay;
	u8 ttl;
};

#define NF_DEAF_TCP_DOFF_MAX	15
#define NF_DEAF_MAX_TCP_HDR	(NF_DEAF_TCP_DOFF_MAX * 4)
#define NF_DEAF_V1_TCP_DOFF	10
#define NF_DEAF_V1_TCP_HDR	(NF_DEAF_V1_TCP_DOFF * 4)
#define NF_DEAF_BUF_SIZE	SZ_2K
#define NF_DEAF_BUF_DEFAULT	"GET / HTTP/1.1\r\nHost: www.speedtest.cn\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n"
#define NF_DEAF_MAX_PAYLOAD4	(NF_DEAF_BUF_SIZE - sizeof(struct iphdr) - NF_DEAF_MAX_TCP_HDR)
#define NF_DEAF_MAX_PAYLOAD6	(NF_DEAF_BUF_SIZE - sizeof(struct ipv6hdr) - NF_DEAF_MAX_TCP_HDR)

struct nf_deaf_skb_cb {
	union {
		struct inet_skb_parm _4;
		struct inet6_skb_parm _6;
	};
	struct net *net;
	struct sock *sk;
	int (*okfn)(struct net *, struct sock *, struct sk_buff *);
	bool from_timer_queue;
};
#define NF_DEAF_SKB_CB(skb) ((struct nf_deaf_skb_cb *)(skb)->cb)

struct nf_deaf_timer {
	struct list_head list;
	struct timer_list timer;
	int size;
};

static DEFINE_PER_CPU(struct nf_deaf_timer, skb_tx_timer);
static char __read_mostly buf[NF_DEAF_BUF_SIZE] __aligned(NF_DEAF_BUF_SIZE) = NF_DEAF_BUF_DEFAULT;
static unsigned int __read_mostly buf_size = sizeof(NF_DEAF_BUF_DEFAULT) - 1;
static struct dentry *dir;

#ifdef CONFIG_DEBUG_FS
static ssize_t
nf_deaf_buf_read(struct file *file, char __user *to, size_t count, loff_t *ppos)
{
	struct inode *inode = file->f_inode;
	ssize_t ret;

	inode_lock_shared(inode);
	ret = simple_read_from_buffer(to, count, ppos, buf, READ_ONCE(buf_size));
	inode_unlock_shared(inode);
	return ret;
}

static ssize_t
nf_deaf_buf_write(struct file *file, const char __user *from, size_t count, loff_t *ppos)
{
	struct inode *inode = file->f_inode;
	loff_t pos = 0;
	ssize_t ret;

	inode_lock(inode);
	ret = simple_write_to_buffer(buf, NF_DEAF_BUF_SIZE, &pos, from, count);
	if (ret < 0)
		goto out;

	WRITE_ONCE(buf_size, (unsigned int)pos);
	inode->i_size = pos;
	*ppos = pos;
out:
	inode_unlock(inode);
	return ret;
}

static const struct file_operations nf_deaf_fops = {
	.owner	= THIS_MODULE,
	.read	= nf_deaf_buf_read,
	.write	= nf_deaf_buf_write,
	.llseek	= default_llseek,
};
#endif

static unsigned int
nf_deaf_postrouting_hook4(void *priv, struct sk_buff *skb,
			  const struct nf_hook_state *state);
static unsigned int
nf_deaf_postrouting_hook6(void *priv, struct sk_buff *skb,
			  const struct nf_hook_state *state);

static bool
nf_deaf_parse_mark(u32 mark, struct nf_deaf_opts *opts)
{
	memset(opts, 0, sizeof(*opts));

	/* 优先检查 dea_fork (高 12 位 0xdea) */
	if (FIELD_GET(V2_MAGIC_MASK, mark) == V2_MAGIC_VAL) {
		opts->mode = NF_DEAF_MODE_V2;
		opts->corrupt_ackseq = !!(mark & V2_WR_ACKSEQ);
		opts->corrupt_seq = !!(mark & V2_WR_SEQ);
		opts->corrupt_chksum = !!(mark & V2_WR_CHKSUM);
		opts->repeat = FIELD_GET(V2_REPEAT, mark);
		opts->delay = FIELD_GET(V2_DELAY, mark);
		opts->ttl = FIELD_GET(V2_TTL, mark);
		return true;
	}

	/* 兼容原版 deaf_v1 (高 16 位 0xdeaf) */
	if (FIELD_GET(V1_MAGIC_MASK, mark) == V1_MAGIC_VAL) {
		opts->mode = NF_DEAF_MODE_V1;
		opts->corrupt_ackseq = !!(mark & V1_WR_ACKSEQ);
		opts->corrupt_seq = !!(mark & V1_WR_SEQ);
		opts->corrupt_chksum = !!(mark & V1_WR_CHKSUM);
		opts->repeat = FIELD_GET(V1_REPEAT, mark);
		opts->delay = FIELD_GET(V1_DELAY, mark);
		opts->ttl = FIELD_GET(V1_TTL, mark);
		return true;
	}

	return false;
}

static unsigned int
nf_deaf_tcp_hdr_len(const struct tcphdr *oth, const struct nf_deaf_opts *opts)
{
	if (opts->mode == NF_DEAF_MODE_V2) {
		unsigned int orig_len = oth->doff * 4;

		if (orig_len >= sizeof(struct tcphdr) && orig_len <= NF_DEAF_MAX_TCP_HDR)
			return orig_len;
		return sizeof(struct tcphdr);
	}

	return NF_DEAF_V1_TCP_HDR;
}

static void
nf_deaf_tcp_init(struct tcphdr *th, const struct tcphdr *oth,
		 const struct nf_deaf_opts *opts, unsigned int tcphdrlen,
		 const u8 *payload_data, unsigned int payloadsize)
{
	u8 *dst_payload;

	th->source = oth->source;
	th->dest = oth->dest;
	th->seq = oth->seq ^ htonl((u32)opts->corrupt_seq << 31);
	th->ack_seq = oth->ack_seq ^ htonl((u32)opts->corrupt_ackseq << 31);
	th->res1 = 0;
	th->doff = tcphdrlen / 4;
	tcp_flag_byte(th) = tcp_flag_byte(oth);
	th->check = 0;
	th->urg_ptr = 0;

	if (opts->mode == NF_DEAF_MODE_V2) {
		unsigned int opt_len = tcphdrlen - sizeof(*th);

		th->window = oth->window ? oth->window : htons(65535);
		if (opt_len > 0)
			memcpy((u8 *)th + sizeof(*th), (const u8 *)oth + sizeof(*oth), opt_len);
	} else {
		__be16 *data = (void *)th + sizeof(*th);

		th->window = oth->window;
		data[0] = htons(0x1312);
		if (tcphdrlen >= NF_DEAF_V1_TCP_HDR)
			data[9] = 0;
	}

	dst_payload = (u8 *)th + tcphdrlen;
	if (payloadsize > 0 && payload_data)
		memcpy(dst_payload, payload_data, payloadsize);
}

static struct sk_buff *
nf_deaf_alloc_and_init_skb(const struct sk_buff *oskb, unsigned int l3hdrsize,
			   unsigned int tcphdrlen, unsigned int payloadsize)
{
	struct dst_entry *dst;
	struct sk_buff *skb;
	unsigned int total_len = l3hdrsize + tcphdrlen + payloadsize;

	if (unlikely(!skb_dst(oskb)))
		return NULL;

	skb = alloc_skb(LL_MAX_HEADER + total_len + 32, GFP_ATOMIC);
	if (unlikely(!skb))
		return NULL;

	skb_reserve(skb, LL_MAX_HEADER);
	__skb_put(skb, total_len);
	skb_copy_queue_mapping(skb, oskb);
	dst = dst_clone(skb_dst(oskb));
	skb->dev = dst->dev;
	skb_dst_set(skb, dst);
	skb_reset_network_header(skb);
	skb_set_transport_header(skb, l3hdrsize);

	return skb;
}

static int
nf_deaf_send_generated_skb(struct sk_buff *skb,
			   const struct nf_hook_state *state, u32 repeat)
{
	int i;

	for (i = 0; i < repeat; i++) {
		struct sk_buff *nskb;

		nskb = skb_clone(skb, GFP_ATOMIC);
		if (unlikely(!nskb))
			break;

		if (unlikely(state->okfn(state->net, state->sk, nskb)))
			break;
	}

	return state->okfn(state->net, state->sk, skb);
}

static void
nf_deaf_timer_resched(struct timer_list *timer, unsigned long tick)
{
	timer->expires = tick + jiffies;
	add_timer(timer);
}

static unsigned int
nf_deaf_enqueue_skb(struct sk_buff *skb, const struct nf_hook_state *state,
		    unsigned long delay)
{
	struct nf_deaf_timer *percpu_timer = this_cpu_ptr(&skb_tx_timer);
	struct timer_list *timer = &percpu_timer->timer;
	struct list_head *list = &percpu_timer->list;

	if (unlikely(list_empty(list)))
		nf_deaf_timer_resched(timer, delay);
	else if (unlikely(percpu_timer->size >= 1000))
		return NF_DROP;

	skb->skb_mstamp_ns = get_jiffies_64() + delay;
	BUILD_BUG_ON(sizeof(*NF_DEAF_SKB_CB(skb)) > sizeof(skb->cb));
	NF_DEAF_SKB_CB(skb)->net = state->net;
	NF_DEAF_SKB_CB(skb)->sk = state->sk;
	NF_DEAF_SKB_CB(skb)->okfn = state->okfn;
	NF_DEAF_SKB_CB(skb)->from_timer_queue = true;
	list_add_tail(&skb->list, list);
	percpu_timer->size++;
	return NF_STOLEN;
}

static void
nf_deaf_send_queued_skb(struct sk_buff *skb)
{
#if IS_ENABLED(CONFIG_NF_CONNTRACK)
	struct net *net = NF_DEAF_SKB_CB(skb)->net;
	struct nf_hook_entries *entries;
	struct nf_hook_entry *entry;
	struct nf_hook_state state;
	unsigned int ret;

	switch (skb->protocol) {
	case htons(ETH_P_IP):
		entries = rcu_dereference(net->nf.hooks_ipv4[NF_INET_POST_ROUTING]);
		if (!entries || entries->num_hook_entries == 0)
			goto skip;
		entry = &entries->hooks[entries->num_hook_entries - 1];
		if (entry->hook == nf_deaf_postrouting_hook4) {
			goto skip;
		} else {
			state.pf = NFPROTO_IPV4;
		}
		break;
	case htons(ETH_P_IPV6):
		entries = rcu_dereference(net->nf.hooks_ipv6[NF_INET_POST_ROUTING]);
		if (!entries || entries->num_hook_entries == 0)
			goto skip;
		entry = &entries->hooks[entries->num_hook_entries - 1];
		if (entry->hook == nf_deaf_postrouting_hook6) {
			goto skip;
		} else {
			state.pf = NFPROTO_IPV6;
		}
		break;
	default:
		WARN_ON_ONCE(1);
		goto skip;
	}
	state.hook = NF_INET_POST_ROUTING;
	state.in = skb->dev;
	state.out = skb_dst(skb) ? skb_dst(skb)->dev : NULL;
	state.sk = NF_DEAF_SKB_CB(skb)->sk;
	state.net = NF_DEAF_SKB_CB(skb)->net;
	state.okfn = NF_DEAF_SKB_CB(skb)->okfn;
	ret = nf_hook_entry_hookfn(entry, skb, &state);
	switch (ret & NF_VERDICT_MASK) {
	case NF_ACCEPT:
		break;
	case NF_DROP:
	case NF_QUEUE:
		kfree_skb(skb);
		fallthrough;
	default:
		return;
	}

skip:
#endif	/* CONFIG_NF_CONNTRACK */
	NF_DEAF_SKB_CB(skb)->okfn(NF_DEAF_SKB_CB(skb)->net,
				  NF_DEAF_SKB_CB(skb)->sk, skb);
}

static void
nf_deaf_dequeue_skb(struct timer_list *timer)
{
	struct nf_deaf_timer *percpu_timer = from_timer(percpu_timer, timer, timer);
	struct list_head *list = &percpu_timer->list;
	struct sk_buff *skb, *tmp;
	u64 now;

	now = get_jiffies_64();
	list_for_each_entry_safe(skb, tmp, list, list) {
		if (time_after64(skb->skb_mstamp_ns, now)) {
			nf_deaf_timer_resched(timer, skb->skb_mstamp_ns - now);
			break;
		}

		skb->skb_mstamp_ns = 0;
		skb_list_del_init(skb);
		percpu_timer->size--;
		nf_deaf_send_queued_skb(skb);
	}
}

static int
nf_deaf_xmit4(const struct sk_buff *oskb, const struct iphdr *oiph,
	      const struct tcphdr *oth, const struct nf_deaf_opts *opts,
	      const struct nf_hook_state *state)
{
	unsigned int tcphdrlen = nf_deaf_tcp_hdr_len(oth, opts);
	unsigned int max_payload = NF_DEAF_BUF_SIZE - sizeof(struct iphdr) - tcphdrlen;
	unsigned int tmp_buf_size = min_t(unsigned int, READ_ONCE(buf_size), max_payload);
	u8 payload_copy[NF_DEAF_BUF_SIZE];
	struct sk_buff *skb;
	struct iphdr *iph;
	struct tcphdr *th;

	if (tmp_buf_size > 0)
		memcpy(payload_copy, buf, tmp_buf_size);

	skb = nf_deaf_alloc_and_init_skb(oskb, sizeof(*iph), tcphdrlen, tmp_buf_size);
	if (unlikely(!skb))
		return -ENOMEM;

	skb->protocol = htons(ETH_P_IP);
	IPCB(skb)->iif = IPCB(oskb)->iif;
	IPCB(skb)->flags = IPCB(oskb)->flags;
	iph = ip_hdr(skb);
	*iph = *oiph;
	iph->check = 0;
	iph->ihl = 5;
	iph->tot_len = htons(sizeof(*iph) + tcphdrlen + tmp_buf_size);
	iph->ttl = opts->ttl ? opts->ttl : iph->ttl;
	iph->check = ip_fast_csum(iph, iph->ihl);

	th = (void *)iph + sizeof(*iph);
	nf_deaf_tcp_init(th, oth, opts, tcphdrlen,
			 tmp_buf_size > 0 ? payload_copy : NULL, tmp_buf_size);

	th->check = tcp_v4_check(tcphdrlen + tmp_buf_size, iph->saddr, iph->daddr,
				 csum_partial(th, tcphdrlen + tmp_buf_size, 0));
	if (opts->corrupt_chksum)
		th->check = ~th->check;

	return nf_deaf_send_generated_skb(skb, state, opts->repeat);
}

static int
nf_deaf_xmit6(const struct sk_buff *oskb, const struct ipv6hdr *oip6h,
	      const struct tcphdr *oth, const struct nf_deaf_opts *opts,
	      const struct nf_hook_state *state)
{
	unsigned int tcphdrlen = nf_deaf_tcp_hdr_len(oth, opts);
	unsigned int max_payload = NF_DEAF_BUF_SIZE - sizeof(struct ipv6hdr) - tcphdrlen;
	unsigned int tmp_buf_size = min_t(unsigned int, READ_ONCE(buf_size), max_payload);
	u8 payload_copy[NF_DEAF_BUF_SIZE];
	struct sk_buff *skb;
	struct ipv6hdr *ip6h;
	struct tcphdr *th;

	if (tmp_buf_size > 0)
		memcpy(payload_copy, buf, tmp_buf_size);

	skb = nf_deaf_alloc_and_init_skb(oskb, sizeof(*ip6h), tcphdrlen, tmp_buf_size);
	if (unlikely(!skb))
		return -ENOMEM;

	skb->protocol = htons(ETH_P_IPV6);
	IP6CB(skb)->iif = IP6CB(oskb)->iif;
	IP6CB(skb)->flags = IP6CB(oskb)->flags;
	ip6h = ipv6_hdr(skb);
	*ip6h = *oip6h;
	ip6h->payload_len = htons(tcphdrlen + tmp_buf_size);
	ip6h->hop_limit = opts->ttl ? opts->ttl : ip6h->hop_limit;

	th = (void *)ip6h + sizeof(*ip6h);
	nf_deaf_tcp_init(th, oth, opts, tcphdrlen,
			 tmp_buf_size > 0 ? payload_copy : NULL, tmp_buf_size);
	th->check = csum_ipv6_magic(&ip6h->saddr, &ip6h->daddr, tcphdrlen + tmp_buf_size,
				    IPPROTO_TCP, csum_partial(th, tcphdrlen + tmp_buf_size, 0));
	if (opts->corrupt_chksum)
		th->check = ~th->check;

	return nf_deaf_send_generated_skb(skb, state, opts->repeat);
}

static unsigned int
nf_deaf_postrouting_hook4(void *priv, struct sk_buff *skb,
			  const struct nf_hook_state *state)
{
	struct nf_deaf_opts opts;
	struct iphdr *iph;
	struct tcphdr *th;

	if (NF_DEAF_SKB_CB(skb)->from_timer_queue)
		return NF_ACCEPT;

	if (likely(!nf_deaf_parse_mark(skb->mark, &opts)))
		return NF_ACCEPT;

	iph = ip_hdr(skb);
	if (unlikely(iph->protocol != IPPROTO_TCP))
		return NF_ACCEPT;

	if (unlikely(iph->frag_off & htons(IP_MF | IP_OFFSET)))
		return NF_ACCEPT;

	if (unlikely(!pskb_may_pull(skb, skb_transport_offset(skb) + sizeof(*th))))
		return NF_DROP;

	iph = ip_hdr(skb);
	th = tcp_hdr(skb);

	if (unlikely(nf_deaf_xmit4(skb, iph, th, &opts, state)))
		return NF_DROP;

	if (unlikely(!opts.delay))
		return NF_ACCEPT;

	return nf_deaf_enqueue_skb(skb, state, opts.delay);
}

static unsigned int
nf_deaf_postrouting_hook6(void *priv, struct sk_buff *skb,
			  const struct nf_hook_state *state)
{
	struct nf_deaf_opts opts;
	struct ipv6hdr *ip6h;
	struct tcphdr *th;

	if (NF_DEAF_SKB_CB(skb)->from_timer_queue)
		return NF_ACCEPT;

	if (likely(!nf_deaf_parse_mark(skb->mark, &opts)))
		return NF_ACCEPT;

	ip6h = ipv6_hdr(skb);
	if (unlikely(ip6h->nexthdr != NEXTHDR_TCP))
		return NF_ACCEPT;

	if (unlikely(!pskb_may_pull(skb, skb_transport_offset(skb) + sizeof(*th))))
		return NF_DROP;

	ip6h = ipv6_hdr(skb);
	th = tcp_hdr(skb);

	if (unlikely(nf_deaf_xmit6(skb, ip6h, th, &opts, state)))
		return NF_DROP;

	if (unlikely(!opts.delay))
		return NF_ACCEPT;

	return nf_deaf_enqueue_skb(skb, state, opts.delay);
}

static const struct nf_hook_ops nf_deaf_postrouting_hooks[] = {
	{
		.hook		= nf_deaf_postrouting_hook4,
		.pf		= NFPROTO_IPV4,
		.hooknum	= NF_INET_POST_ROUTING,
		.priority	= NF_IP_PRI_CONNTRACK_CONFIRM - 1,
	},
	{
		.hook		= nf_deaf_postrouting_hook6,
		.pf		= NFPROTO_IPV6,
		.hooknum	= NF_INET_POST_ROUTING,
		.priority	= NF_IP6_PRI_LAST - 1,
	},
};

static int __init nf_deaf_init(void)
{
	struct dentry __maybe_unused *file;
	int ret, i;

#ifdef CONFIG_DEBUG_FS
	dir = debugfs_create_dir(KBUILD_MODNAME, NULL);
	if (IS_ERR(dir))
		return PTR_ERR(dir);

	file = debugfs_create_file("buf", 0644, dir, NULL, &nf_deaf_fops);
	if (IS_ERR(file)) {
		ret = PTR_ERR(file);
		goto out;
	} else {
		file->d_inode->i_size = sizeof(NF_DEAF_BUF_DEFAULT) - 1;
	}
#endif

	for_each_possible_cpu(i) {
		struct nf_deaf_timer *percpu_timer = per_cpu_ptr(&skb_tx_timer, i);

		INIT_LIST_HEAD(&percpu_timer->list);
		timer_setup(&percpu_timer->timer, nf_deaf_dequeue_skb, TIMER_PINNED);
	}

	ret = nf_register_net_hooks(&init_net, nf_deaf_postrouting_hooks, ARRAY_SIZE(nf_deaf_postrouting_hooks));
	if (ret)
		goto out;

	return 0;
out:
	debugfs_remove(dir);
	return ret;
}
module_init(nf_deaf_init);

static void __exit nf_deaf_exit(void)
{
	int i;

	debugfs_remove(dir);
	nf_unregister_net_hooks(&init_net, nf_deaf_postrouting_hooks, ARRAY_SIZE(nf_deaf_postrouting_hooks));

	for_each_possible_cpu(i) {
		struct nf_deaf_timer *percpu_timer = per_cpu_ptr(&skb_tx_timer, i);
		struct sk_buff *skb, *tmp;

		del_timer_sync(&percpu_timer->timer);

		list_for_each_entry_safe(skb, tmp, &percpu_timer->list, list)
			kfree_skb(skb);
	}
}
module_exit(nf_deaf_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Netfilter TCP packet injection and delay module (dea_fork + deaf_v1)");
