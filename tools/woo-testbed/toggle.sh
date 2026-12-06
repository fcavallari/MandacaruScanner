#!/usr/bin/env bash
# ./toggle.sh checkout block|classic   which page is the store's checkout page: /checkout/ (block) or /checkout-classic/
# ./toggle.sh checkout classic-in-place /checkout/ itself holds the classic checkout and is the checkout page
# ./toggle.sh gateways extra on|off    cod + bacs (positive control: they create real orders); default off
# ./toggle.sh skimmer blur|fakeform|xor|self|off   the opt-in test skimmer (option mandacaru_test_skimmer); on = blur
set -euo pipefail
cd "$(dirname "$0")"
dc() { docker compose -p mandacaru-woo-testbed "$@"; }
wp() { dc run --rm -T wpcli "$@"; }

# block / classic (the phase-1 meaning, used by the spike scripts): /checkout/ holds the block
# checkout, and woocommerce_checkout_page_id points at /checkout/ or /checkout-classic/.
# classic-in-place: /checkout/ itself holds [woocommerce_checkout] and stays the checkout page. That is
# what check_checkout_run.py uses for its classic flavour, because Mandacaru's checkout run lands on
# /checkout/ (the block cart serves no Proceed link, so it falls back to the survey's guess). The block
# content is kept in the option mandacaru_block_checkout_content; block and classic put it back.
# /checkout-classic/ keeps its own [woocommerce_checkout] in every mode.
CHECKOUT_PHP='
$flavour = getenv("FLAVOUR");  # block | classic | classic-in-place
$page = get_page_by_path("checkout");
if (!$page) { WP_CLI::error("no /checkout/ page (run setup.sh)"); }
$saved = get_option("mandacaru_block_checkout_content");
$classic = "<!-- wp:shortcode -->[woocommerce_checkout]<!-- /wp:shortcode -->";
if ($flavour === "classic-in-place") {
  if (has_block("woocommerce/checkout", $page)) { update_option("mandacaru_block_checkout_content", $page->post_content, false); }
  wp_update_post(array("ID" => $page->ID, "post_content" => $classic));
  update_option("woocommerce_checkout_page_id", $page->ID);
  WP_CLI::success("/checkout/ (page " . $page->ID . ") holds the classic checkout and is the checkout page");
  return;
}
if (!has_block("woocommerce/checkout", $page)) {
  if (!$saved) { WP_CLI::error("/checkout/ is not the block checkout and no saved block content to restore"); }
  wp_update_post(array("ID" => $page->ID, "post_content" => $saved));
}
$target = $flavour === "classic" ? get_page_by_path("checkout-classic") : $page;
if (!$target) { WP_CLI::error("no /checkout-classic/ page (run setup.sh)"); }
update_option("woocommerce_checkout_page_id", $target->ID);
WP_CLI::success("/checkout/ holds the block checkout; the checkout page is /" . $target->post_name . "/");
'

case "${1:-} ${2:-}" in
  "checkout block"|"checkout classic"|"checkout classic-in-place")
    dc run --rm -T -e FLAVOUR="$2" wpcli eval "$CHECKOUT_PHP"
    ;;
  "gateways extra")
    case "${3:-}" in on) v=true ;; off) v=false ;; *) echo "usage: $0 gateways extra on|off" >&2; exit 2 ;; esac
    for g in cod bacs; do wp wc payment_gateway update "$g" --enabled="$v" --user=admin >/dev/null; done
    echo "cod and bacs enabled=$v"
    ;;
  "skimmer on")   wp option update mandacaru_test_skimmer blur ;;
  "skimmer blur"|"skimmer fakeform"|"skimmer xor"|"skimmer self")
                  wp option update mandacaru_test_skimmer "$2" ;;
  "skimmer off")  wp option update mandacaru_test_skimmer 0 ;;
  *) echo "usage: $0 checkout block|classic|classic-in-place | gateways extra on|off | skimmer blur|fakeform|xor|self|off" >&2; exit 2 ;;
esac
