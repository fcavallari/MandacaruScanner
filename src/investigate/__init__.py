"""Investigation tools for obfuscated checkout-skimmer loaders.

The site survey (``src/scanner``) finds a compromise from the outside. These tools follow one up:
given a site, its export or an indicator, they close the gaps a field case left open, where the
malicious host was two hops and three encodings away from anything stored on the site.

* ``indicators``  tool 1: an indicator in every encoded form, across files and database rows;
* ``stored``      tools 2 and 6: page-builder containers decoded, scripts extracted and scored,
                  every database hit attributed to its post, revision and author;
* ``rendered``    tool 3: /cart/ and /checkout/ fetched with a real cart, inline scripts diffed;
* ``dynamic``     tool 4: the same flow in headless Chromium, recorded over CDP;
* ``heuristics``  tool 5: the scored checks the other tools share;
* ``layers``      the recursive decoder tools 1 and 2 share;
* ``report``      findings, saved evidence (SHA-256) and the JSON and text output.

Everything a target returns or stores is hostile data: it is decoded and matched, never run in this
process. Only tool 4 runs page code, in the scanner's sandboxed browser behind its egress proxy.
The CLI is ``tools/investigate/investigate.py``.
"""
