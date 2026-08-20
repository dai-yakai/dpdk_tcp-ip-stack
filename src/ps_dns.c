/**
* SimpleDNS 
* copy from https://github.com/mwarning/SimpleDNS.git
*/

#include "ps_dns.h"


/*
* Masks and constants.
*/

static const uint32_t QR_MASK = 0x8000;
static const uint32_t OPCODE_MASK = 0x7800;
static const uint32_t AA_MASK = 0x0400;
static const uint32_t TC_MASK = 0x0200;
static const uint32_t RD_MASK = 0x0100;
static const uint32_t RA_MASK = 0x0080;
static const uint32_t RCODE_MASK = 0x000F;



bool get_A_Record(uint8_t addr[4], const char domain_name[])
{
  if (strcmp("baidu.com", domain_name) == 0) {
    addr[0] = 192;
    addr[1] = 168;
    addr[2] = 1;
    addr[3] = 1;
    return true;
  } else {
    return false;
  }
}

bool get_AAAA_Record(uint8_t addr[16], const char domain_name[])
{
  if (strcmp("foo.bar.com", domain_name) == 0) {
    addr[0] = 0xfe;
    addr[1] = 0x80;
    addr[2] = 0x00;
    addr[3] = 0x00;
    addr[4] = 0x00;
    addr[5] = 0x00;
    addr[6] = 0x00;
    addr[7] = 0x00;
    addr[8] = 0x00;
    addr[9] = 0x00;
    addr[10] = 0x00;
    addr[11] = 0x00;
    addr[12] = 0x00;
    addr[13] = 0x00;
    addr[14] = 0x00;
    addr[15] = 0x01;
    return true;
  } else {
    return false;
  }
}

bool get_TXT_Record(const char **addr, const char domain_name[])
{
  if (strcmp("foo.bar.com", domain_name) == 0) {
    *addr = "abcdefg";
    return true;
  } else {
    return false;
  }
}

/*
* Debugging functions.
*/

void print_hex(uint8_t *buf, size_t len)
{
  size_t i;
  //printf("%zu bytes:\n", len);
  for (i = 0; i < len; i += 1)
    printf("%02x ", buf[i]);
  //printf("\n");
}

void print_resource_record(struct ResourceRecord *rr)
{
  int i;
  while (rr) {
    printf("  ResourceRecord { name '%s', type %u, class %u, ttl %u, rd_length %u, ",
      rr->name,
      rr->type,
      rr->class,
      rr->ttl,
      rr->rd_length
   );

    union ResourceData *rd = &rr->rd_data;
    switch (rr->type) {
      case A_Resource_RecordType:
        printf("Address Resource Record { address ");

        for (i = 0; i < 4; i += 1)
          printf("%s%u", (i ? "." : ""), rd->a_record.addr[i]);

        printf(" }");
        break;
      case AAAA_Resource_RecordType:
        printf("AAAA Resource Record { address ");

        for (i = 0; i < 16; i += 1)
          printf("%s%02x", (i ? ":" : ""), rd->aaaa_record.addr[i]);

        printf(" }");
        break;
      case TXT_Resource_RecordType:
        printf("Text Resource Record { txt_data '%s' }",
          rd->txt_record.txt_data
        );
        break;
      default:
        printf("Unknown Resource Record { ??? }");
    }
    printf("}\n");
    rr = rr->next;
  }
}

void print_message(struct Message *msg)
{
  struct Question *q;

  printf("QUERY { ID: %02x", msg->id);
  printf(". FIELDS: [ QR: %u, OpCode: %u ]", msg->qr, msg->opcode);
  printf(", QDcount: %u", msg->qdCount);
  printf(", ANcount: %u", msg->anCount);
  printf(", NScount: %u", msg->nsCount);
  printf(", ARcount: %u,\n", msg->arCount);

  q = msg->questions;
  while (q) {
    printf("  Question { qName '%s', qType %u, qClass %u }\n",
      q->qName,
      q->qType,
      q->qClass
    );
    q = q->next;
  }

  //print_resource_record(msg->answers);
  //print_resource_record(msg->authorities);
  //print_resource_record(msg->additionals);

  printf("}\n");
}


/*
* Basic memory operations.
*/

size_t get16bits(const uint8_t **buffer)
{
  uint16_t value;

  memcpy(&value, *buffer, 2);
  *buffer += 2;

  return ntohs(value);
}

void put8bits(uint8_t **buffer, uint8_t value)
{
  memcpy(*buffer, &value, 1);
  *buffer += 1;
}

void put16bits(uint8_t **buffer, uint16_t value)
{
  value = htons(value);
  memcpy(*buffer, &value, 2);
  *buffer += 2;
}

void put32bits(uint8_t **buffer, uint32_t value)
{
  value = htonl(value);
  memcpy(*buffer, &value, 4);
  *buffer += 4;
}


/*
* Deconding/Encoding functions.
*/

// 3foo3bar3com0 => foo.bar.com (No full validation is done!)
char *decode_domain_name(const uint8_t **buf, size_t buflen)
{
  char domain[256];
  for (size_t i = 1; i < MIN(256, buflen); i += 1) {
    uint8_t c = (*buf)[i];
    if (c == 0) {
      domain[i - 1] = 0;
      *buf += i + 1;
      return strdup(domain);
    } else if ((c >= 'a' && c <= 'z') || c == '-' || (c >= '0' && c <= '9')) {
      domain[i - 1] = c;
    } else {
      domain[i - 1] = '.';
    }
  }

  return NULL;
}

// foo.bar.com => 3foo3bar3com0
void encode_domain_name(uint8_t **buffer, const char *domain)
{
  uint8_t *buf = *buffer;
  const char *beg = domain;
  const char *pos;
  int len = 0;
  int i = 0;

  while ((pos = strchr(beg, '.'))) {
    len = pos - beg;
    buf[i] = len;
    i += 1;
    memcpy(buf+i, beg, len);
    i += len;

    beg = pos + 1;
  }

  len = strlen(domain) - (beg - domain);

  buf[i] = len;
  i += 1;

  memcpy(buf + i, beg, len);
  i += len;

  buf[i] = 0;
  i += 1;

  *buffer += i;
}

bool decode_header(struct Message *msg, const uint8_t **buf, size_t buflen)
{
  if (buflen < 12) {
    return false;
  }

  msg->id = get16bits(buf);

  uint32_t fields = get16bits(buf);
  msg->qr = (fields & QR_MASK) >> 15;
  msg->opcode = (fields & OPCODE_MASK) >> 11;
  msg->aa = (fields & AA_MASK) >> 10;
  msg->tc = (fields & TC_MASK) >> 9;
  msg->rd = (fields & RD_MASK) >> 8;
  msg->ra = (fields & RA_MASK) >> 7;
  msg->rcode = (fields & RCODE_MASK) >> 0;

  msg->qdCount = get16bits(buf);
  msg->anCount = get16bits(buf);
  msg->nsCount = get16bits(buf);
  msg->arCount = get16bits(buf);

  return true;
}

void encode_header(struct Message *msg, uint8_t **buffer)
{
  put16bits(buffer, msg->id);

  int fields = 0;
  fields |= (msg->qr << 15) & QR_MASK;
  fields |= (msg->rcode << 0) & RCODE_MASK;
  // TODO: insert the rest of the fields
  put16bits(buffer, fields);

  put16bits(buffer, msg->qdCount);
  put16bits(buffer, msg->anCount);
  put16bits(buffer, msg->nsCount);
  put16bits(buffer, msg->arCount);
}

bool decode_msg(struct Message *msg, const uint8_t *buf, size_t buflen)
{
  const uint8_t *cur = buf;
  const uint8_t *end = buf + buflen;

  if (buflen > BUFFER_SIZE) {
    printf("Too much input data!\n");
    return false;
  }

  if (!decode_header(msg, &cur, end - cur)) {
    printf("Failed to decode header!\n");
    return false;
  }

  if (msg->anCount != 0 || msg->nsCount != 0) {
    printf("Only questions expected!\n");
    return false;
  }

  // parse questions
  uint32_t qcount = msg->qdCount;
  for (size_t i = 0; i < qcount; i += 1) {
    struct Question *q = calloc(1, sizeof(struct Question));

    q->qName = decode_domain_name(&cur, end - cur);

    if (q->qName == NULL) {
      printf("Failed to decode domain name!\n");
      free(q);
      return false;
    }

    if ((end - cur) < 4) {
      printf("Data too small!\n");
      free(q->qName);
      free(q);
      return false;
    }

    q->qType = get16bits(&cur);
    q->qClass = get16bits(&cur);

    // prepend question to questions list
    q->next = msg->questions;
    msg->questions = q;
  }

  // We do not expect any resource records to parse here.

  return true;
}

// For every question in the message add a appropiate resource record
// in either section 'answers', 'authorities' or 'additionals'.
void resolve_query(struct Message *msg)
{
  struct ResourceRecord *beg;
  struct ResourceRecord *rr;
  struct Question *q;

  // leave most values intact for response
  msg->qr = 1; // this is a response
  msg->aa = 1; // this server is authoritative
  msg->ra = 0; // no recursion available
  msg->rcode = Ok_ResponseType;

  // should already be 0
  msg->anCount = 0;
  msg->nsCount = 0;
  msg->arCount = 0;

  // for every question append resource records
  q = msg->questions;
  while (q) {
    rr = calloc(1, sizeof(struct ResourceRecord));

    rr->name = strdup(q->qName);
    rr->type = q->qType;
    rr->class = q->qClass;
    rr->ttl = 60*60; // in seconds; 0 means no caching

    // printf("Query for '%s'\n", q->qName);

    // We only can only answer two question types so far
    // and the answer (resource records) will be all put
    // into the answers list.
    // This behavior is probably non-standard!
    switch (q->qType) {
      case A_Resource_RecordType:
        rr->rd_length = 4;
        if (!get_A_Record(rr->rd_data.a_record.addr, q->qName)) {
          free(rr->name);
          free(rr);
          goto next;
        }
        break;
      case AAAA_Resource_RecordType:
        rr->rd_length = 16;
        if (!get_AAAA_Record(rr->rd_data.aaaa_record.addr, q->qName)) {
          free(rr->name);
          free(rr);
          goto next;
        }
        break;
      case TXT_Resource_RecordType:
        if (!get_TXT_Record(&(rr->rd_data.txt_record.txt_data), q->qName)) {
          free(rr->name);
          free(rr);
          goto next;
        }
        int txt_data_len = strlen(rr->rd_data.txt_record.txt_data);
        rr->rd_length = txt_data_len + 1;
        rr->rd_data.txt_record.txt_data_len = txt_data_len;
        break;
      /*
      case NS_Resource_RecordType:
      case CNAME_Resource_RecordType:
      case SOA_Resource_RecordType:
      case PTR_Resource_RecordType:
      case MX_Resource_RecordType:
      case TXT_Resource_RecordType:
      */

      case PTR_Resource_RecordType:
        if (strcmp(q->qName, "225.137.168.192.in-addr.arpa") != 0) {
          free(rr->name);
          free(rr);
          goto next;
        }

        rr->rd_data.ptr_record.name = strdup(DNS_NAME);
        rr->rd_length = strlen(DNS_NAME) + 2;
        break;

      default:
        free(rr->name);
        free(rr);
        msg->rcode = NotImplemented_ResponseType;
        printf("Cannot answer question of type %d.\n", q->qType);
        goto next;
    }

    msg->anCount++;

    // prepend resource record to answers list
    beg = msg->answers;
    msg->answers = rr;
    rr->next = beg;

    // jump here to omit question
    next:

    // process next question
    q = q->next;
  }
}

/* @return false upon failure, true upon success */
bool encode_resource_records(struct ResourceRecord *rr, uint8_t **buffer)
{
  int i;

  while (rr) {
    // Answer questions by attaching resource sections.
    encode_domain_name(buffer, rr->name);
    put16bits(buffer, rr->type);
    put16bits(buffer, rr->class);
    put32bits(buffer, rr->ttl);
    put16bits(buffer, rr->rd_length);

    switch (rr->type) {
      case A_Resource_RecordType:
        for (i = 0; i < 4; i += 1)
          put8bits(buffer, rr->rd_data.a_record.addr[i]);
        break;
      case AAAA_Resource_RecordType:
        for (i = 0; i < 16; i += 1)
          put8bits(buffer, rr->rd_data.aaaa_record.addr[i]);
        break;
      case TXT_Resource_RecordType:
        put8bits(buffer, rr->rd_data.txt_record.txt_data_len);
        for (i = 0; i < rr->rd_data.txt_record.txt_data_len; i++)
          put8bits(buffer, rr->rd_data.txt_record.txt_data[i]);
        break;

      case PTR_Resource_RecordType:
        encode_domain_name(buffer, rr->rd_data.ptr_record.name);
        break;

      default:
        fprintf(stderr, "Unknown type %u. => Ignore resource record.\n", rr->type);
        return false;
    }

    rr = rr->next;
  }

  return true;
}

/* @return false upon failure, true upon success */
bool encode_msg(struct Message *msg, uint8_t **buffer)
{
  encode_header(msg, buffer);

  struct Question *q = msg->questions;
  while (q) {
    encode_domain_name(buffer, q->qName);
    put16bits(buffer, q->qType);
    put16bits(buffer, q->qClass);

    q = q->next;
  }

  if (!encode_resource_records(msg->answers, buffer)) {
    return false;
  }

  if (!encode_resource_records(msg->authorities, buffer)) {
    return false;
  }

  if (!encode_resource_records(msg->additionals, buffer)) {
    return false;
  }

  return true;
}

void free_resource_records(struct ResourceRecord *rr)
{
  struct ResourceRecord *next;

  while (rr) {
    free(rr->name);
    next = rr->next;
    free(rr);
    rr = next;
  }
}

void free_questions(struct Question *qq)
{
  struct Question *next;

  while (qq) {
    free(qq->qName);
    next = qq->next;
    free(qq);
    qq = next;
  }
}

// #ifdef FUZZER
// int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
// {
//   struct Message msg = {0};

//   // Assume `data` is a DNS query packet and `size` is its length.
//   // You might need to adapt this if your decode_msg function expects
//   // a different format or additional parameters.
//   decode_msg(&msg, data, size);

//   /* Print query */
//   print_message(&msg);

//   /* Resolve query and put the answers into the query message */
//   resolve_query(&msg);

//   /* Print response */
//   print_message(&msg);

//   // Free any resources allocated by decode_msg to prevent memory leaks.
//   free_questions(msg.questions);
//   free_resource_records(msg.answers);
//   free_resource_records(msg.authorities);
//   free_resource_records(msg.additionals);

//   return 0; // Non-zero return values are reserved for future use.
// }
// #else
// int main()
// {
//   // buffer for input/output binary packet
//   uint8_t buffer[BUFFER_SIZE];
//   struct sockaddr_in client_addr;
//   socklen_t addr_len = sizeof(struct sockaddr_in);
//   struct sockaddr_in addr;
//   int rc;
//   ssize_t nbytes;
//   int sock;
//   int port = 9000;

//   struct Message msg;
//   memset(&msg, 0, sizeof(struct Message));

//   addr.sin_family = AF_INET;
//   addr.sin_addr.s_addr = INADDR_ANY;
//   addr.sin_port = htons(port);

//   sock = socket(AF_INET, SOCK_DGRAM, 0);

//   rc = bind(sock, (struct sockaddr*) &addr, addr_len);

//   if (rc != 0) {
//     printf("Could not bind: %s\n", strerror(errno));
//     return 1;
//   }

//   printf("Listening on port %u.\n", port);

//   while (1) {
//     free_questions(msg.questions);
//     free_resource_records(msg.answers);
//     free_resource_records(msg.authorities);
//     free_resource_records(msg.additionals);
//     memset(&msg, 0, sizeof(struct Message));

//     /* Receive DNS query */
//     nbytes = recvfrom(sock, buffer, sizeof(buffer), 0, (struct sockaddr *) &client_addr, &addr_len);

//     /* failed to read query */
//     if (nbytes < 0) {
//       continue;
//     }

//     /* Try to decode query */
//     if (!decode_msg(&msg, buffer, nbytes)) {
//       continue;
//     }

//     /* Print query */
//     print_message(&msg);

//     /* Resolve query and put the answers into the query message */
//     resolve_query(&msg);

//     /* Print response */
//     print_message(&msg);

//     uint8_t *p = buffer;
//     if (!encode_msg(&msg, &p)) {
//       continue;
//     }

//     /* Send DNS response */
//     size_t buflen = p - buffer;
//     sendto(sock, buffer, buflen, 0, (struct sockaddr*) &client_addr, addr_len);
//   }
// }
// #endif

void ps_dns_process(void* arg){
    struct rte_mbuf* udp_mbuf = (struct rte_mbuf*)arg;

    struct rte_ether_hdr* eth_hdr = rte_pktmbuf_mtod(udp_mbuf, struct rte_ether_hdr*);
    struct rte_ipv4_hdr* ipv4_hdr = rte_pktmbuf_mtod_offset(udp_mbuf, struct rte_ipv4_hdr*, sizeof(struct rte_ether_hdr));

    struct rte_udp_hdr* udp_hdr = 
        (struct rte_udp_hdr*)((unsigned char*)ipv4_hdr + sizeof(struct rte_ipv4_hdr));

    uint16_t pkt_length = ntohs(udp_hdr->dgram_len);
    uint16_t nbytes = pkt_length - sizeof(struct rte_udp_hdr);

    uint8_t* data = (uint8_t*)(udp_hdr + 1);

    struct Message msg;
    memset(&msg, 0, sizeof(struct Message));

    decode_msg(&msg, data, nbytes);

    resolve_query(&msg);

    uint8_t *p = data;
    encode_msg(&msg, &p);

    // send udp pkt
    uint16_t dns_len = (uint16_t)(p - data);
    uint16_t udp_len = sizeof(struct rte_udp_hdr) + dns_len;
    uint16_t ip_len = sizeof(struct rte_ipv4_hdr) + udp_len;
    uint16_t total_len = sizeof(struct rte_ether_hdr) + ip_len;

    // swap ethernet mac
    struct rte_ether_addr tmp_mac;
    rte_ether_addr_copy(&eth_hdr->s_addr, &tmp_mac);
    rte_ether_addr_copy(&eth_hdr->d_addr, &eth_hdr->s_addr);
    rte_ether_addr_copy(&tmp_mac, &eth_hdr->d_addr);

    // swap ip
    uint32_t tmp_ip = ipv4_hdr->src_addr;
    ipv4_hdr->src_addr = ipv4_hdr->dst_addr;
    ipv4_hdr->dst_addr = tmp_ip;

    // swap udp port
    uint16_t tmp_port = udp_hdr->src_port;
    udp_hdr->src_port = udp_hdr->dst_port;
    udp_hdr->dst_port = tmp_port;

    // update lengths
    udp_mbuf->pkt_len = total_len;
    udp_mbuf->data_len = total_len;

    ipv4_hdr->total_length = htons(ip_len);
    udp_hdr->dgram_len = htons(udp_len);

    // update checksums
    ipv4_hdr->hdr_checksum = 0;
    ipv4_hdr->hdr_checksum = rte_ipv4_cksum(ipv4_hdr);

    udp_hdr->dgram_cksum = 0;
    udp_hdr->dgram_cksum = rte_ipv4_udptcp_cksum(ipv4_hdr, udp_hdr);

    // send udp pkt
    t_ps_inout_ringbuffer* ring = ps_get_inout_ringbuffer();
    rte_ring_mp_enqueue_burst(ring->out_ring, (void**)&udp_mbuf, 1, NULL);

    free_questions(msg.questions);
    free_resource_records(msg.answers);
    free_resource_records(msg.authorities);
    free_resource_records(msg.additionals);
    
    
}