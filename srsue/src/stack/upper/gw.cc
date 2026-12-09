#include <poll.h>
// SPDX-FileCopyrightText: Copyright (C) 2013-2026 Software Radio Systems Limited
// SPDX-License-Identifier: AGPL-3.0-or-later

#include "srsue/hdr/stack/upper/gw.h"
#include "srsran/common/standard_streams.h"
#include "srsran/interfaces/ue_pdcp_interfaces.h"
#include "srsran/upper/ipv6.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/if_tun.h>
#include <linux/ip.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <netinet/in.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

namespace srsue {

gw::gw(srslog::basic_logger& logger_) : thread("GW"), logger(logger_), tft_matcher(logger) {}

int gw::init(const gw_args_t& args_, stack_interface_gw* stack_)
{
  stack      = stack_;
  args       = args_;
  run_enable = true;

  logger.set_level(srslog::str_to_basic_level(args.log.gw_level));
  logger.set_hex_dump_max_size(args.log.gw_hex_limit);

  metrics_tp = std::chrono::high_resolution_clock::now();

  // MBSFN
  mbsfn_sock_fd = socket(AF_INET, SOCK_DGRAM, 0);
  if (mbsfn_sock_fd < 0) {
    logger.error("Failed to create MBSFN sink socket");
    return SRSRAN_ERROR;
  }
  if (fcntl(mbsfn_sock_fd, F_SETFL, O_NONBLOCK)) {
    logger.error("Failed to set non-blocking MBSFN sink socket");
    return SRSRAN_ERROR;
  }

  mbsfn_sock_addr.sin_family = AF_INET;
  if (inet_pton(mbsfn_sock_addr.sin_family, "127.0.0.1", &mbsfn_sock_addr.sin_addr.s_addr) != 1) {
    perror("inet_pton");
    return false;
  }

  return SRSRAN_SUCCESS;
}

gw::~gw()
{
  if (tun_fd > 0) {
    close(tun_fd);
  }
}

void gw::stop()
{
  if (run_enable) {
    run_enable = false;
    if (if_up) {
      if_up = false;

      // Wait thread to exit gracefully otherwise might leave a mutex locked
      int cnt = 0;
      while (running && cnt < 100) {
        usleep(10000);
        cnt++;
      }
      wait_thread_finish();

      current_ip_addr = 0;
    }
    // TODO: tear down TUN device?
  }
  {
    std::lock_guard<std::mutex> lock(gw_mutex);
    close_ims_if_locked();
  }

  if (mbsfn_sock_fd) {
    close(mbsfn_sock_fd);
  }
}

void gw::get_metrics(gw_metrics_t& m, const uint32_t nof_tti)
{
  std::lock_guard<std::mutex> lock(gw_mutex);

  std::chrono::duration<double> secs = std::chrono::high_resolution_clock::now() - metrics_tp;

  double dl_tput_mbps_real_time = (dl_tput_bytes * 8 / (double)1e6) / secs.count();
  double ul_tput_mbps_real_time = (ul_tput_bytes * 8 / (double)1e6) / secs.count();

  // Use the provided TTI counter to compute rate for metrics interface
  m.dl_tput_mbps = (nof_tti > 0) ? ((dl_tput_bytes * 8 / (double)1e6) / (nof_tti / 1000.0)) : 0.0;
  m.ul_tput_mbps = (nof_tti > 0) ? ((ul_tput_bytes * 8 / (double)1e6) / (nof_tti / 1000.0)) : 0.0;

  logger.debug("gw_rx_rate_mbps=%4.2f (real=%4.2f), gw_tx_rate_mbps=%4.2f (real=%4.2f)",
               m.dl_tput_mbps,
               dl_tput_mbps_real_time,
               m.ul_tput_mbps,
               ul_tput_mbps_real_time);

  // reset counters and store time
  metrics_tp    = std::chrono::high_resolution_clock::now();
  dl_tput_bytes = 0;
  ul_tput_bytes = 0;
}

/*******************************************************************************
  PDCP interface
*******************************************************************************/
void gw::write_pdu(uint32_t lcid, srsran::unique_byte_buffer_t pdu)
{
  if (!pdu || pdu->N_bytes < 20) {
    return;
  }

  std::lock_guard<std::mutex> lock(gw_mutex);

  if (!if_up) {
    return;
  }

  int target_fd = tun_fd;
  bool to_ims   = false;

  if (ims_default_bearer_id != NOT_ASSIGNED) {
    uint32_t bearer_id = stack->get_eps_bearer_for_lcid(lcid);

    if (bearer_id < 5 || bearer_id > 15) {
      logger.warning("Dropping downlink packet with unknown EPS bearer");
      return;
    }

    uint32_t parent = bearer_id;

    auto it = dedicated_bearer_parents.find(bearer_id);

    if (it != dedicated_bearer_parents.end()) {
      parent = it->second;
    }

    if (parent == static_cast<uint32_t>(ims_default_bearer_id)) {
      target_fd = ims_tun_fd;
      to_ims = true;
    } else if (parent != static_cast<uint32_t>(default_eps_bearer_id)) {
      logger.warning("Dropping downlink packet with unknown PDN");
      return;
    }
  }

  const auto* ip =
      reinterpret_cast<const struct iphdr*>(pdu->msg);

  if (ip->version == 4) {
    if (to_ims && ntohl(ip->daddr) != ims_ip_addr) {
      logger.warning("Dropping IMS packet with incorrect destination IP");
      return;
    }
  } else if (ip->version != 6 || to_ims) {
    return;
  }

  if (target_fd < 0) {
    return;
  }

  int n = write(target_fd, pdu->msg, pdu->N_bytes);

  if (n < 0 || static_cast<uint32_t>(n) != pdu->N_bytes) {
    logger.warning("Downlink TUN write failed");
    return;
  }

  dl_tput_bytes += pdu->N_bytes;
}

void gw::write_pdu_mch(uint32_t lcid, srsran::unique_byte_buffer_t pdu)
{
  if (pdu->N_bytes > 2) {
    logger.info(pdu->msg,
                pdu->N_bytes,
                "RX MCH PDU (%d B). Stack latency: %ld us",
                pdu->N_bytes,
                pdu->get_latency_us().count());
    {
      std::unique_lock<std::mutex> lock(gw_mutex);
      dl_tput_bytes += pdu->N_bytes;
    }

    // Hack to drop initial 2 bytes
    pdu->msg += 2;
    pdu->N_bytes -= 2;
    struct in_addr dst_addr;
    memcpy(&dst_addr.s_addr, &pdu->msg[16], 4);

    if (!if_up) {
      if (run_enable) {
        logger.warning("TUN/TAP not up - dropping gw RX message");
      }
    } else {
      int n = write(tun_fd, pdu->msg, pdu->N_bytes);
      if (n > 0 && (pdu->N_bytes != (uint32_t)n)) {
        logger.warning("DL TUN/TAP write failure");
      }
    }
  }
}

/*******************************************************************************
  NAS interface
*******************************************************************************/
int gw::setup_if_addr(uint32_t eps_bearer_id, uint8_t pdn_type, uint32_t ip_addr, uint8_t* ipv6_if_addr, char* err_str)
{
  int err;

  // Make sure the worker thread is terminated before spawning a new one.
  if (running) {
    run_enable = false;
    wait_thread_finish();
  }
  if (pdn_type == LIBLTE_MME_PDN_TYPE_IPV4 || pdn_type == LIBLTE_MME_PDN_TYPE_IPV4V6) {
    err = setup_if_addr4(ip_addr, err_str);
    if (err != SRSRAN_SUCCESS) {
      return err;
    }
  }
  if (pdn_type == LIBLTE_MME_PDN_TYPE_IPV6 || pdn_type == LIBLTE_MME_PDN_TYPE_IPV4V6) {
    err = setup_if_addr6(ipv6_if_addr, err_str);
    if (err != SRSRAN_SUCCESS) {
      return err;
    }
  }

  default_eps_bearer_id = static_cast<int>(eps_bearer_id);

  // Setup a thread to receive packets from the TUN device
  run_enable = true;
  start(GW_THREAD_PRIO);

  return SRSRAN_SUCCESS;
}

void gw::close_ims_if_locked()
{
  ims_tft_matcher.reset();

  for (auto it = dedicated_bearer_parents.begin();
       it != dedicated_bearer_parents.end();) {
    if (it->second == ims_default_bearer_id) {
      it = dedicated_bearer_parents.erase(it);
    } else {
      ++it;
    }
  }

  if (ims_tun_fd >= 0) {
    close(ims_tun_fd);
  }

  ims_tun_fd            = -1;
  ims_default_bearer_id = NOT_ASSIGNED;
  ims_ip_addr           = 0;
}

int gw::setup_ims_if_addr(uint32_t eps_bearer_id, uint32_t ip_addr)
{
  std::lock_guard<std::mutex> lock(gw_mutex);

  if (!if_up ||
      eps_bearer_id < 5 ||
      eps_bearer_id > 15 ||
      ip_addr == 0 ||
      ip_addr == current_ip_addr ||
      eps_bearer_id == static_cast<uint32_t>(default_eps_bearer_id) ||
      args.tun_dev_name == "tun_ims") {
    logger.error("Invalid secondary IMS gateway parameters");
    return SRSRAN_ERROR;
  }

  if (ims_tun_fd >= 0) {
    if (ims_default_bearer_id == static_cast<int32_t>(eps_bearer_id) &&
        ims_ip_addr == ip_addr) {
      return SRSRAN_SUCCESS;
    }

    logger.error("Secondary IMS gateway already configured");
    return SRSRAN_ERROR;
  }

  int original_ns = -1;
  int target_ns   = -1;

  if (!args.netns.empty()) {
    original_ns = open("/proc/thread-self/ns/net", O_RDONLY | O_CLOEXEC);

    std::string path = "/run/netns/" + args.netns;
    target_ns = open(path.c_str(), O_RDONLY | O_CLOEXEC);

    if (original_ns < 0 ||
        target_ns < 0 ||
        setns(target_ns, CLONE_NEWNET) < 0) {
      if (original_ns >= 0) {
        close(original_ns);
      }
      if (target_ns >= 0) {
        close(target_ns);
      }

      logger.error("Unable to enter IMS gateway network namespace");
      return SRSRAN_ERROR;
    }
  }

  int fd = open("/dev/net/tun", O_RDWR | O_NONBLOCK | O_CLOEXEC);
  int ctl = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);

  struct ifreq req = {};
  strncpy(req.ifr_name, "tun_ims", IFNAMSIZ - 1);
  req.ifr_flags = IFF_TUN | IFF_NO_PI | IFF_TUN_EXCL;

  bool ok = fd >= 0 && ctl >= 0;

  if (ok) {
    ok = ioctl(fd, TUNSETIFF, &req) == 0;
  }

  if (ok) {
    req.ifr_addr.sa_family = AF_INET;
    reinterpret_cast<struct sockaddr_in*>(&req.ifr_addr)
        ->sin_addr.s_addr = htonl(ip_addr);

    ok = ioctl(ctl, SIOCSIFADDR, &req) == 0;
  }

  if (ok) {
    req.ifr_netmask.sa_family = AF_INET;
    reinterpret_cast<struct sockaddr_in*>(&req.ifr_netmask)
        ->sin_addr.s_addr = htonl(0xffffffffu);

    ok = ioctl(ctl, SIOCSIFNETMASK, &req) == 0;
  }

  if (ok) {
    ok = ioctl(ctl, SIOCGIFFLAGS, &req) == 0;
  }

  if (ok) {
    req.ifr_flags |= IFF_UP;
    ok = ioctl(ctl, SIOCSIFFLAGS, &req) == 0;
  }

  if (ctl >= 0) {
    close(ctl);
  }

  if (original_ns >= 0) {
    if (setns(original_ns, CLONE_NEWNET) < 0) {
      logger.error("Unable to restore original network namespace");
      ok = false;
    }

    close(original_ns);
    close(target_ns);
  }

  if (!ok) {
    if (fd >= 0) {
      close(fd);
    }

    logger.error("Unable to configure secondary IMS tunnel");
    return SRSRAN_ERROR;
  }

  ims_tun_fd            = fd;
  ims_default_bearer_id = static_cast<int32_t>(eps_bearer_id);
  ims_ip_addr           = ip_addr;

  logger.info("IMS gateway configured: tun_ims, EPS bearer %u",
              eps_bearer_id);

  return SRSRAN_SUCCESS;
}

int gw::deactivate_eps_bearer(const uint32_t eps_bearer_id)
{
  std::lock_guard<std::mutex> lock(gw_mutex);

  if (ims_default_bearer_id != NOT_ASSIGNED &&
      eps_bearer_id == static_cast<uint32_t>(ims_default_bearer_id)) {
    close_ims_if_locked();
    return SRSRAN_SUCCESS;
  }

  // only deactivation of default bearer
  if (eps_bearer_id == static_cast<uint32_t>(default_eps_bearer_id)) {
    logger.debug("Deactivating EPS bearer %d", eps_bearer_id);
    tft_matcher.reset();

    for (auto it = dedicated_bearer_parents.begin();
         it != dedicated_bearer_parents.end();) {
      if (it->second == default_eps_bearer_id) {
        it = dedicated_bearer_parents.erase(it);
      } else {
        ++it;
      }
    }

    default_eps_bearer_id = NOT_ASSIGNED;
    return SRSRAN_SUCCESS;
  } else {
    // delete TFT template (if any) for this bearer
    tft_matcher.delete_tft_for_eps_bearer(eps_bearer_id);
    ims_tft_matcher.delete_tft_for_eps_bearer(eps_bearer_id);
    dedicated_bearer_parents.erase(eps_bearer_id);
    return SRSRAN_SUCCESS;
  }
}

bool gw::is_running()
{
  return running;
}

int gw::apply_pdn_traffic_flow_template(
    uint8_t eps_bearer_id,
    uint8_t linked_eps_bearer_id,
    const LIBLTE_MME_TRAFFIC_FLOW_TEMPLATE_STRUCT* tft)
{
  std::lock_guard<std::mutex> lock(gw_mutex);

  if (eps_bearer_id < 5 ||
      eps_bearer_id > 15 ||
      eps_bearer_id == default_eps_bearer_id ||
      eps_bearer_id == ims_default_bearer_id ||
      (linked_eps_bearer_id != default_eps_bearer_id &&
       linked_eps_bearer_id != ims_default_bearer_id)) {
    logger.error("Invalid dedicated EPS bearer association");
    return SRSRAN_ERROR;
  }

  auto existing = dedicated_bearer_parents.find(eps_bearer_id);

  if (existing != dedicated_bearer_parents.end() &&
      existing->second != linked_eps_bearer_id) {
    logger.error("Dedicated EPS bearer belongs to another PDN");
    return SRSRAN_ERROR;
  }

  auto& matcher = linked_eps_bearer_id == ims_default_bearer_id
                      ? ims_tft_matcher
                      : tft_matcher;

  int result = matcher.apply_traffic_flow_template(eps_bearer_id, tft);

  if (result == SRSRAN_SUCCESS) {
    dedicated_bearer_parents[eps_bearer_id] = linked_eps_bearer_id;
  }

  return result;
}

int gw::apply_traffic_flow_template(
    const uint8_t& erab_id,
    const LIBLTE_MME_TRAFFIC_FLOW_TEMPLATE_STRUCT* tft)
{
  std::lock_guard<std::mutex> lock(gw_mutex);

  auto parent = dedicated_bearer_parents.find(erab_id);

  if (parent != dedicated_bearer_parents.end() &&
      parent->second == ims_default_bearer_id) {
    return ims_tft_matcher.apply_traffic_flow_template(erab_id, tft);
  }

  if (ims_default_bearer_id != NOT_ASSIGNED &&
      parent == dedicated_bearer_parents.end() &&
      erab_id != default_eps_bearer_id) {
    logger.error("No PDN association for TFT modification");
    return SRSRAN_ERROR;
  }

  return tft_matcher.apply_traffic_flow_template(erab_id, tft);
}

void gw::set_test_loop_mode(const test_loop_mode_state_t mode, const uint32_t ip_pdu_delay_ms)
{
  logger.error("UE test loop mode not supported");
}

/*******************************************************************************
  RRC interface
*******************************************************************************/
void gw::add_mch_port(uint32_t lcid, uint32_t port)
{
  if (lcid > 0 && lcid < SRSRAN_N_MCH_LCIDS) {
    mbsfn_ports[lcid] = port;
  }
}

/********************/
/*    GW Receive    */
/********************/
void gw::run_thread()
{
  logger.info("GW multi-PDN receiver thread starting");

  running = true;
  bool prefer_ims = false;

  while (run_enable) {
    auto pdu = srsran::make_byte_buffer();

    if (!pdu) {
      usleep(10000);
      continue;
    }

    uint8_t eps_bearer_id = 0;
    int32_t parent_bearer = NOT_ASSIGNED;
    bool    from_ims      = false;

    {
      std::unique_lock<std::mutex> lock(gw_mutex);

      struct pollfd fds[2] = {};

      fds[0].fd     = tun_fd;
      fds[0].events = POLLIN;
      fds[1].fd     = ims_tun_fd;
      fds[1].events = POLLIN;

      // Keep descriptor ownership stable during poll and read.
      int ready = poll(fds, 2, 5);

      if (ready <= 0 || !run_enable) {
        continue;
      }

      // Alternate preference to avoid starving either PDN.


      int selected = -1;

      if (prefer_ims && (fds[1].revents & POLLIN)) {
        selected = 1;
      } else if (fds[0].revents & POLLIN) {
        selected = 0;
      } else if (fds[1].revents & POLLIN) {
        selected = 1;
      }

      if (selected < 0) {
        continue;
      }

      from_ims   = selected == 1;
      prefer_ims = !from_ims;

      parent_bearer = from_ims
                          ? ims_default_bearer_id
                          : default_eps_bearer_id;

      int n = read(fds[selected].fd,
                   pdu->msg,
                   pdu->get_tailroom());

      if (n < 20 || parent_bearer == NOT_ASSIGNED) {
        continue;
      }

      pdu->N_bytes = n;

      const auto* ip = reinterpret_cast<const struct iphdr*>(pdu->msg);

      if (ip->version == 4) {
        if (ip->ihl < 5 ||
            static_cast<uint32_t>(ip->ihl * 4) > pdu->N_bytes ||
            ntohs(ip->tot_len) != pdu->N_bytes) {
          continue;
        }

        if (from_ims && ntohl(ip->saddr) != ims_ip_addr) {
          logger.warning("Dropping IMS packet with incorrect source IP");
          continue;
        }
      } else if (ip->version == 6 && !from_ims) {
        if (pdu->N_bytes < 40) {
          continue;
        }

        const auto* ip6 =
            reinterpret_cast<const struct ipv6hdr*>(pdu->msg);

        if (static_cast<uint32_t>(ntohs(ip6->payload_len)) + 40 !=
            pdu->N_bytes) {
          continue;
        }
      } else {
        continue;
      }

      eps_bearer_id = static_cast<uint8_t>(parent_bearer);

      auto& matcher = from_ims ? ims_tft_matcher : tft_matcher;
      matcher.check_tft_filter_match(pdu, eps_bearer_id);
    }

    // Never hold the gateway mutex while waiting for RRC service.
    if (!stack->has_active_radio_bearer(eps_bearer_id)) {
      stack->start_service_request();

      for (unsigned i = 0;
           i < 40 && run_enable &&
           !stack->has_active_radio_bearer(eps_bearer_id);
           ++i) {
        usleep(100000);
      }
    }

    if (!run_enable) {
      break;
    }

    {
      std::lock_guard<std::mutex> lock(gw_mutex);

      const int32_t current_parent = from_ims
                                         ? ims_default_bearer_id
                                         : default_eps_bearer_id;

      if (current_parent != parent_bearer ||
          !stack->has_active_radio_bearer(eps_bearer_id)) {
        continue;
      }

      if (eps_bearer_id != parent_bearer) {
        auto it = dedicated_bearer_parents.find(eps_bearer_id);

        if (it == dedicated_bearer_parents.end() ||
            it->second != parent_bearer) {
          continue;
        }
      }

      pdu->set_timestamp();
      ul_tput_bytes += pdu->N_bytes;

      stack->write_sdu(eps_bearer_id, std::move(pdu));
    }
  }

  running = false;
  logger.info("GW multi-PDN receiver thread exiting");
}

/**************************/
/* TUN Interface Helpers  */
/**************************/
int gw::init_if(char* err_str)
{
  if (if_up) {
    return SRSRAN_ERROR_ALREADY_STARTED;
  }

  // change into netns
  if (!args.netns.empty()) {
    std::string netns("/run/netns/");
    netns += args.netns;
    netns_fd = open(netns.c_str(), O_RDONLY);
    if (netns_fd == -1) {
      err_str = strerror(errno);
      logger.error("Failed to find netns %s (%s): %s", args.netns.c_str(), netns.c_str(), err_str);
      return SRSRAN_ERROR_CANT_START;
    }
    if (setns(netns_fd, CLONE_NEWNET) == -1) {
      err_str = strerror(errno);
      logger.error("Failed to change netns: %s", err_str);
      return SRSRAN_ERROR_CANT_START;
    }
  }

  // Construct the TUN device
  tun_fd = open("/dev/net/tun", O_RDWR | O_NONBLOCK);
  logger.info("TUN file descriptor = %d", tun_fd);
  if (0 > tun_fd) {
    err_str = strerror(errno);
    logger.error("Failed to open TUN device: %s", err_str);
    return SRSRAN_ERROR_CANT_START;
  }

  memset(&ifr, 0, sizeof(ifr));
  ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
  strncpy(
      ifr.ifr_ifrn.ifrn_name, args.tun_dev_name.c_str(), std::min(args.tun_dev_name.length(), (size_t)(IFNAMSIZ - 1)));
  ifr.ifr_ifrn.ifrn_name[IFNAMSIZ - 1] = 0;
  if (0 > ioctl(tun_fd, TUNSETIFF, &ifr)) {
    err_str = strerror(errno);
    logger.error("Failed to set TUN device name: %s", err_str);
    close(tun_fd);
    return SRSRAN_ERROR_CANT_START;
  }

  // Bring up the interface
  sock = socket(AF_INET, SOCK_DGRAM, 0);
  if (0 > ioctl(sock, SIOCGIFFLAGS, &ifr)) {
    err_str = strerror(errno);
    logger.error("Failed to bring up socket: %s", err_str);
    close(tun_fd);
    return SRSRAN_ERROR_CANT_START;
  }
  ifr.ifr_flags |= IFF_UP | IFF_RUNNING;
  if (0 > ioctl(sock, SIOCSIFFLAGS, &ifr)) {
    err_str = strerror(errno);
    logger.error("Failed to set socket flags: %s", err_str);
    close(tun_fd);
    return SRSRAN_ERROR_CANT_START;
  }

  // Delete link-local IPv6 address.
  struct in6_addr in6p;
  char            addr_str[INET6_ADDRSTRLEN];
  if (find_ipv6_addr(&in6p)) {
    logger.debug("Found link-local IPv6 address: %s", inet_ntop(AF_INET6, &in6p, addr_str, INET6_ADDRSTRLEN));
    del_ipv6_addr(&in6p);
  } else {
    logger.warning("Could not find link-local IPv6 address.");
  }
  if_up = true;

  return SRSRAN_SUCCESS;
}

int gw::setup_if_addr4(uint32_t ip_addr, char* err_str)
{
  if (ip_addr != current_ip_addr) {
    if (!if_up) {
      if (init_if(err_str)) {
        logger.error("init_if failed");
        return SRSRAN_ERROR_CANT_START;
      }
    }

    if (sock > 0) {
      close(sock);
    }
    // Setup the IP address
    sock                                                  = socket(AF_INET, SOCK_DGRAM, 0);
    ifr.ifr_addr.sa_family                                = AF_INET;
    ((struct sockaddr_in*)&ifr.ifr_addr)->sin_addr.s_addr = htonl(ip_addr);
    if (0 > ioctl(sock, SIOCSIFADDR, &ifr)) {
      err_str = strerror(errno);
      logger.debug("Failed to set socket address: %s", err_str);
      close(tun_fd);
      return SRSRAN_ERROR_CANT_START;
    }
    ifr.ifr_netmask.sa_family = AF_INET;
    if (inet_pton(ifr.ifr_netmask.sa_family,
                  args.tun_dev_netmask.c_str(),
                  &((struct sockaddr_in*)&ifr.ifr_netmask)->sin_addr.s_addr) != 1) {
      logger.error("Invalid tun_dev_netmask: %s", args.tun_dev_netmask.c_str());
      srsran::console("Invalid tun_dev_netmask: %s\n", args.tun_dev_netmask.c_str());
      perror("inet_pton");
      return SRSRAN_ERROR_CANT_START;
    }
    if (0 > ioctl(sock, SIOCSIFNETMASK, &ifr)) {
      err_str = strerror(errno);
      logger.debug("Failed to set socket netmask: %s", err_str);
      close(tun_fd);
      return SRSRAN_ERROR_CANT_START;
    }
    current_ip_addr = ip_addr;
  }
  return SRSRAN_SUCCESS;
}

int gw::setup_if_addr6(uint8_t* ipv6_if_id, char* err_str)
{
  struct sockaddr_in6 sai;
  struct in6_ifreq    ifr6;
  bool                match = true;

  for (int i = 0; i < 8; i++) {
    if (ipv6_if_id[i] != current_if_id[i]) {
      match = false;
      break;
    }
  }

  if (!match) {
    if (!if_up) {
      if (init_if(err_str)) {
        logger.error("init_if failed");
        return SRSRAN_ERROR_CANT_START;
      }
    }

    if (sock > 0) {
      close(sock);
    }
    // Setup the IP address
    sock                   = socket(AF_INET6, SOCK_DGRAM, 0);
    ifr.ifr_addr.sa_family = AF_INET6;

    if (inet_pton(AF_INET6, "fe80::", (void*)&sai.sin6_addr) <= 0) {
      logger.error("Bad address");
      return SRSRAN_ERROR_CANT_START;
    }

    memcpy(&sai.sin6_addr.s6_addr[8], ipv6_if_id, 8);
    if (ioctl(sock, SIOGIFINDEX, &ifr) < 0) {
      perror("SIOGIFINDEX");
      return SRSRAN_ERROR_CANT_START;
    }
    ifr6.ifr6_ifindex   = ifr.ifr_ifindex;
    ifr6.ifr6_prefixlen = 64;
    memcpy((char*)&ifr6.ifr6_addr, (char*)&sai.sin6_addr, sizeof(struct in6_addr));

    if (ioctl(sock, SIOCSIFADDR, &ifr6) < 0) {
      err_str = strerror(errno);
      logger.error("Could not set IPv6 Link local address. Error %s", err_str);
      return SRSRAN_ERROR_CANT_START;
    }

    for (int i = 0; i < 8; i++) {
      current_if_id[i] = ipv6_if_id[i];
    }
  }

  return SRSRAN_SUCCESS;
}

bool gw::find_ipv6_addr(struct in6_addr* in6_out)
{
  int               n, rtattrlen, fd = -1;
  unsigned int      if_index;
  struct rtattr *   rta, *rtatp;
  struct nlmsghdr*  nlmp;
  struct ifaddrmsg* rtmp;
  struct in6_addr*  in6p;
  char              buf[2048];
  struct {
    struct nlmsghdr  n;
    struct ifaddrmsg r;
    char             buf[1024];
  } req;

  logger.debug("Trying to obtain IPv6 addr of %s interface", args.tun_dev_name.c_str());

  // Get Interface Index
  if_index = if_nametoindex(args.tun_dev_name.c_str());
  if (if_index == 0) {
    logger.error("Could not find interface index");
    goto err_out;
  }

  // Open NETLINK socket
  fd = socket(PF_NETLINK, SOCK_DGRAM, NETLINK_ROUTE);
  if (fd < 0) {
    logger.error("Error openning NETLINK socket -- %s", strerror(errno));
    goto err_out;
  }

  // We use RTM_GETADDR to get the ip address from the kernel
  memset(&req, 0, sizeof(req));
  req.n.nlmsg_len   = NLMSG_LENGTH(sizeof(struct ifaddrmsg));
  req.n.nlmsg_flags = NLM_F_REQUEST | NLM_F_MATCH;
  req.n.nlmsg_type  = RTM_GETADDR;

  // AF_INET6 is used to signify the kernel to fetch only ipv6 entires.
  req.r.ifa_family = AF_INET6;

  // Fill up all the attributes for the rtnetlink header.
  // The length is important. 16 signifies we are requesting IPv6 addresses
  rta          = (struct rtattr*)(((char*)&req) + NLMSG_ALIGN(req.n.nlmsg_len));
  rta->rta_len = RTA_LENGTH(16);

  // Time to send and recv the message from kernel
  n = send(fd, &req, req.n.nlmsg_len, 0);
  if (n < 0) {
    logger.error("Error sending NETLINK message to kernel -- %s", strerror(errno));
    goto err_out;
  }

  n = recv(fd, buf, sizeof(buf), 0);
  if (n < 0) {
    logger.error("Error receiving from NETLINK socket");
    goto err_out;
  }

  if (n == 0) {
    logger.error("Nothing received from NETLINK Socket");
    goto err_out;
  }

  // Parse the reply
  for (nlmp = (struct nlmsghdr*)buf; NLMSG_OK(nlmp, n); nlmp = NLMSG_NEXT(nlmp, n)) {
    // Chack NL message type
    if (nlmp->nlmsg_type == NLMSG_DONE) {
      logger.error("Reach end of NETLINK message without finding IPv6 address.");
      goto err_out;
    }
    if (nlmp->nlmsg_type == NLMSG_ERROR) {
      logger.error("NLMSG_ERROR in NETLINK reply");
      goto err_out;
    }
    logger.debug("NETLINK message type %d", nlmp->nlmsg_type);

    // Get IFA message
    rtmp      = (struct ifaddrmsg*)NLMSG_DATA(nlmp);
    rtatp     = (struct rtattr*)IFA_RTA(rtmp);
    rtattrlen = IFA_PAYLOAD(nlmp);
    for (; RTA_OK(rtatp, rtattrlen); rtatp = RTA_NEXT(rtatp, rtattrlen)) {
      // We are looking IFA_ADDRESS rt_attribute type.
      // For more info on the different types see man(7) rtnetlink.
      if (rtatp->rta_type == IFA_ADDRESS) {
        in6p = (struct in6_addr*)RTA_DATA(rtatp);
        if (if_index == rtmp->ifa_index) {
          for (int i = 0; i < 16; i++) {
            in6_out->s6_addr[i] = in6p->s6_addr[i];
          }
          goto out;
        }
      }
    }
  }

err_out:
  if (fd > 0) {
    close(fd);
  }
  return false;
out:
  close(fd);
  return true;
}

void gw::del_ipv6_addr(struct in6_addr* in6p)
{
  int          status, fd = -1;
  unsigned int if_index;
  struct {
    struct nlmsghdr  n;
    struct ifaddrmsg ifa;
    char             buf[1024];
  } req;

  // Get Interface Index
  if_index = if_nametoindex(args.tun_dev_name.c_str());
  if (if_index == 0) {
    logger.error("Could not find interface index");
    goto out;
  }

  // Open netlink socket
  fd = socket(PF_NETLINK, SOCK_DGRAM, NETLINK_ROUTE);
  if (fd < 0) {
    logger.error("Error openning NETLINK socket -- %s", strerror(errno));
    goto out;
  }

  // We use RTM_DELADDR to delete the ip address from the interface
  memset(&req, 0, sizeof(req));
  req.n.nlmsg_len   = NLMSG_LENGTH(sizeof(struct ifaddrmsg));
  req.n.nlmsg_type  = RTM_DELADDR;
  req.n.nlmsg_flags = NLM_F_REQUEST;

  req.ifa.ifa_family    = AF_INET6;
  req.ifa.ifa_prefixlen = 64;
  req.ifa.ifa_index     = if_index; // set the tun_srsue index
  req.ifa.ifa_scope     = 0;

  // Add RT atribute
  struct rtattr* rta;
  rta           = (struct rtattr*)(((char*)&req.n) + NLMSG_ALIGN(req.n.nlmsg_len));
  rta->rta_type = IFA_LOCAL;
  rta->rta_len  = RTA_LENGTH(16);
  memcpy(RTA_DATA(rta), in6p, 16);
  req.n.nlmsg_len = NLMSG_ALIGN(req.n.nlmsg_len) + rta->rta_len;

  status = send(fd, &req, req.n.nlmsg_len, 0);
  if (status < 0) {
    logger.error("Error sending NETLINK message");
    goto out;
  }

out:
  if (fd >= 0) {
    close(fd);
  }
}
} // namespace srsue
