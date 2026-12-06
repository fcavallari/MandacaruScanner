#!/usr/bin/env bash
# ./toggle.sh checkout block|classic   what the store's checkout page (/checkout/) holds
# ./toggle.sh gateways extra on|off    cod + bacs (positive control: they create real orders); default off
# ./toggle.sh skimmer blur|fakeform|xor|self|off   the opt-in test skimmer (option mandacaru_test_skimmer); on = blur
set -euo pipefail
cd "$(dirname "$0")"
dc() { docker compose -p mandacaru-woo-testbed "$@"; }
wp() { dc run --rm -T wpcli "$@"; }

# /checkout/ is the page Mandacaru's checkout run guesses (a link whose last segment is "checkout"),
# so the classic flavour puts the classic checkout on that page itself: its block content is kept in
# the option mandacaru_block_checkout_content and put back by "checkout block". /checkout-classic/
# keeps its own [woocommerce_checkout] either way.
CHECKOUT_PHP='
$flavour = getenv("FLAVOUR");
$page = get_page_by_path("checkout");
if (!$page) { WP_CLI::error("no /checkout/ page (run setup.sh)"); }
$saved = get_option("mandacaru_block_checkout_content");
$classic = "<!-- wp:shortcode -->[woocommerce_checkout]<!-- /wp:shortcode -->";
if ($flavour === "classic") {
  if (has_block("woocommerce/checkout", $page)) { update_option("mandacaru_block_checkout_content", $page->post_content, false); }
  wp_update_post(array("ID" => $page->ID, "post_content" => $classic));
} else {
  if ($saved) { wp_update_post(array("ID" => $page->ID, "post_content" => $saved)); }
  elseif (!has_block("woocommerce/checkout", $page)) { WP_CLI::error("no saved block content to restore"); }
}
update_option("woocommerce_checkout_page_id", $page->ID);
WP_CLI::success("/checkout/ (page " . $page->ID . ") holds the " . $flavour . " checkout");
'

case "${1:-} ${2:-}" in
  "checkout block"|"checkout classic")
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
  *) echo "usage: $0 checkout block|classic | gateways extra on|off | skimmer blur|fakeform|xor|self|off" >&2; exit 2 ;;
esac
