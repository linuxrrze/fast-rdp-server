# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 Marcel Ritter <marcel@linux-ng.de>
"""Static checks of the roles that need no Ansible (make test-ansible).

- ansible_managed only in templates: ansible-core 2.19+ defines it for the template
  module alone, so `copy: content: "# {{ ansible_managed }}"` fails at deploy time;
- no top-level fact variables (ansible_fqdn, ansible_distribution, ...): with
  INJECT_FACTS_AS_VARS deprecated (removed in ansible-core 2.24) facts are read as
  ansible_facts.* (host names through fastrdp_fqdn / fastrdp_hostname from common).
"""

import re
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
ANSIBLE = REPO / "ansible"
# ansible_* names that are not injected facts
ALLOWED = {"ansible_facts", "ansible_managed", "ansible_check_mode", "ansible_failed_result",
           "ansible_host", "ansible_user", "ansible_become_exe", "ansible_play_hosts"}


def role_files():
    files = sorted(p for p in (ANSIBLE / "roles").rglob("*") if p.is_file() and p.suffix in (".yml", ".j2"))
    return files + [ANSIBLE / "site.yml"]


class RolesStatic(unittest.TestCase):
    def test_ansible_managed_only_in_templates(self):
        for p in role_files():
            if p.suffix == ".j2":
                continue
            with self.subTest(file=str(p.relative_to(REPO))):
                self.assertNotIn("ansible_managed", p.read_text())

    def test_no_top_level_facts(self):
        for p in role_files():
            used = set(re.findall(r"\b(ansible_[a-z0-9_]+)", p.read_text())) - ALLOWED
            with self.subTest(file=str(p.relative_to(REPO))):
                self.assertEqual(used, set(), "use ansible_facts.<name> (or fastrdp_fqdn / fastrdp_hostname)")

    def test_gnome_dconf_database_is_read(self):
        # copy does not create /etc/dconf/db/local.d, and without a user profile naming
        # system-db:local the settings in it are ignored (neither exists on Ubuntu/Debian)
        role = ANSIBLE / "roles" / "gnome_rd"
        tasks = (role / "tasks" / "main.yml").read_text()
        self.assertLess(tasks.index("/etc/dconf/db/local.d]"), tasks.index("dest: /etc/dconf/db/local.d/50-fastrdp"))
        self.assertIn("system-db:local", tasks)
        self.assertIn("dest: /etc/dconf/profile/user", tasks)
        self.assertIn("dconf-cli", (role / "defaults" / "main.yml").read_text())

    def test_restarts_survive_a_failed_run(self):
        # Handlers run at the end of a play and not at all when it fails; the next run finds
        # the files unchanged and never restarts (sssd kept realm join's config: GPO denied).
        self.assertRegex((ANSIBLE / "ansible.cfg").read_text(), r"(?m)^force_handlers = True$")
        self.assertRegex((ANSIBLE / "site.yml").read_text(), r"(?m)^  force_handlers: true\b")
        identity = (ANSIBLE / "roles" / "identity" / "tasks" / "main.yml").read_text()
        self.assertIn("ansible.builtin.meta: flush_handlers", identity)
        self.assertIn("sss_cache -E", (ANSIBLE / "roles" / "identity" / "handlers" / "main.yml").read_text())

    def test_broker_config_validated_before_install(self):
        # a broker.toml the installed broker rejects must never replace the working one
        # (force_handlers would restart into it), and older packages than these roles stop early
        tasks = (ANSIBLE / "roles" / "broker" / "tasks" / "main.yml").read_text()
        self.assertIn("validate: env PYTHONPATH=/usr/lib/fastrdp/python /usr/bin/python3 -m fastrdp_broker"
                      " --check --config %s", tasks)
        self.assertIn("Installed packages are not older than these roles", tasks)
        # ...and the base role upgrades fastrdp packages older than the roles before that
        repo = (ANSIBLE / "roles" / "base" / "tasks" / "apt_repo.yml").read_text()
        self.assertIn("Upgrade fastrdp packages older than these roles", repo)
        self.assertIn("only_upgrade: true", repo)
        # vendored FreeRDP/xrdp: own versions from packaging/*/debian/changelog
        self.assertIn("Upgrade vendored packages older than these roles", repo)
        # the comparison is the script's (tests/ansible/test_outdated_packages.sh), run before and
        # after the upgrade; still older afterwards stops the play here, not in a later role
        self.assertEqual(repo.count("ansible.builtin.script: \"{{ fastrdp_outdated_cmd }}\""), 2)
        self.assertTrue((ANSIBLE / "roles" / "base" / "files" / "fastrdp-outdated-packages.sh").is_file())
        self.assertIn("Installed fastrdp packages are not older than these roles", repo)
        self.assertIn("Versions of these roles are well-formed", repo)
        common = (ANSIBLE / "roles" / "common" / "defaults" / "main.yml").read_text()
        for f in ("packaging/freerdp/debian/changelog", "packaging/xrdp/debian/changelog"):
            self.assertIn(f, common)
        self.assertIn("fastrdp_roles_version:", (ANSIBLE / "roles" / "common" / "defaults" / "main.yml").read_text())
        self.assertNotIn("name: Validate broker configuration", tasks)

    def test_roles_notify_only_their_own_handlers(self):
        # base runs first and the identity role flushes handlers (meta: flush_handlers) before
        # broker/freerdp_proxy/web_gateway install their units; a handler of a later role run
        # from there fails on a host where the unit does not exist yet (0.6.1 deploy failure)
        roles = ANSIBLE / "roles"
        owner = {}
        for f in roles.glob("*/handlers/main.yml"):
            for name in re.findall(r"(?m)^- name: (.+)$", f.read_text()):
                owner[name] = f.parent.parent.name
        for f in sorted(roles.glob("*/tasks/*.yml")):
            role = f.parent.parent.name
            text = f.read_text()
            self.assertNotRegex(text, r"(?m)^\s*notify:\s*$", f"{f}: multi-line notify (not checked)")
            for m in re.finditer(r"(?m)^\s*notify: (.+)$", text):
                value = m.group(1).strip()
                names = [n.strip() for n in value.strip("[]").split(",")] if value.startswith("[") else [value]
                for name in names:
                    self.assertEqual(owner.get(name), role, f"{f}: notify {name!r} is not a {role} handler")
        handlers = (roles / "base" / "handlers" / "main.yml").read_text()
        for name in ("Try-restart fastrdp services after an upgrade",
                     "Try-restart vendored services after an upgrade", "Try-restart fastrdp-proxy"):
            block = handlers.split(f"- name: {name}", 1)[1].split("\n- name:", 1)[0]
            self.assertIn("try-restart", block)
            self.assertIn("failed_when: fastrdp_try_restart.rc not in [0, 5]", block)

    def test_handler_names_unique_across_roles(self):
        # with two handlers of the same name only the last loaded one runs (base's tolerant
        # "Restart fastrdp-proxy" was silently replaced by freerdp_proxy's)
        seen = {}
        for f in sorted((ANSIBLE / "roles").glob("*/handlers/main.yml")):
            for name in re.findall(r"(?m)^- name: (.+)$", f.read_text()):
                self.assertNotIn(name, seen, f"handler {name!r} in {f.parent.parent.name} and {seen.get(name)}")
                seen[name] = f.parent.parent.name

    def test_join_passwords_never_on_a_command_line(self):
        # /proc/<pid>/cmdline is world-readable: join passwords go on stdin or into the
        # environment of the task, never into the command (security review)
        tasks = ANSIBLE / "roles" / "identity" / "tasks"
        ipa = (tasks / "ipa.yml").read_text()
        self.assertNotIn("--password=", ipa)
        self.assertIn('stdin: "{{ fastrdp_join_password }}"', ipa)
        self.assertIn('stdin: "{{ fastrdp_join_password }}"', (tasks / "ad.yml").read_text())
        for f in sorted(tasks.glob("*.yml")):
            for line in f.read_text().splitlines():
                if "fastrdp_join_password" in line:
                    self.assertRegex(line.strip(), r"^(stdin|JOIN_PW|fastrdp_join_password):|^- |^#",
                                     f"{f.name}: {line.strip()}")

    def test_xorgxrdp_lab_variant_only_in_the_build_path(self):
        # backlog A9: the LAB ONLY patches are applied by the Ansible build alone, each only
        # with its variable, and are part of the build stamp (toggling rebuilds); never in a
        # package
        role = ANSIBLE / "roles" / "xrdp"
        build = (role / "tasks" / "build.yml").read_text()
        main = (role / "tasks" / "main.yml").read_text()
        defaults = (role / "defaults" / "main.yml").read_text()
        for patch, env, var, stamp, patch_var in (
                ("0001-gfxpro-no-tile-skip.patch", "LAB_GFXPRO_NO_TILE_SKIP",
                 "fastrdp_xorgxrdp_lab_gfxpro_no_tile_skip", "-lab-gfxpro-no-tile-skip-",
                 "fastrdp_xorgxrdp_lab_gfxpro_patch"),
                ("0002-gfxpro-fill-partial-tiles.patch", "LAB_GFXPRO_FILL_TILES",
                 "fastrdp_xorgxrdp_lab_gfxpro_fill_tiles", "-lab-gfxpro-fill-tiles-",
                 "fastrdp_xorgxrdp_lab_gfxpro_fill_patch")):
            patch = f"patches/xorgxrdp-lab/{patch}"
            self.assertTrue((REPO / patch).is_file())
            self.assertIn(f'if [ "${env}" = 1 ]; then', build)
            self.assertIn(patch, build)
            self.assertIn(f"{env}: \"{{{{ '1' if {var} | bool", build)
            self.assertIn(stamp, main)
            self.assertIn(f"lookup('ansible.builtin.file', {patch_var})", main)
            self.assertIn(f"{patch_var}: \"{{{{ playbook_dir }}}}/../{patch}\"", defaults)
        # a stamp of another variant left behind would stand for the wrong build
        self.assertLess(build.index("Stamps of earlier builds removed"), build.index("- name: Build stamp"))
        self.assertIn("patches: \"\"", (REPO / "third_party" / "sources.yml").read_text().split("xorgxrdp:", 1)[1])
        for f in sorted((REPO / "packaging").rglob("*")) + sorted((REPO / "debian").rglob("*")):
            if f.is_file() and f.name != "changelog":
                self.assertNotIn("xorgxrdp-lab", f.read_text(errors="replace"), str(f))

    def test_gdm_headless_static_user(self):
        # dbus-daemon (Ubuntu 26.04) drops the unit's DynamicUser client; static gdm user,
        # with the sandboxing DynamicUser implied, and not root (root bypasses GDM's polkit rule)
        tasks = (ANSIBLE / "roles" / "gnome_rd" / "tasks" / "main.yml").read_text()
        for line in ("DynamicUser=no", "User=gdm", "Group=gdm", "ProtectSystem=strict", "ProtectHome=yes",
                     "PrivateTmp=yes"):
            self.assertIn(line, tasks)
        self.assertNotIn("User=root", tasks)
        self.assertIn("gnome-headless-session@.service.d/fastrdp.conf", tasks)
        self.assertIn("daemon_reload: true", (ANSIBLE / "roles" / "gnome_rd" / "handlers" / "main.yml").read_text())

    def test_proxy_logs_to_the_journal(self):
        # WLog's console appender block-buffers stdout in the pipe to journald: late, torn
        # lines (backlog A4). The unit is used by the package and by build installs alike.
        unit = (REPO / "broker" / "session" / "systemd" / "fastrdp-proxy.service").read_text()
        self.assertIn("\nEnvironment=WLOG_APPENDER=JOURNALD\n", unit)
        self.assertIn("\nEnvironment=WLOG_JOURNALD_ID=fastrdp-proxy\n", unit)
        self.assertIn("AF_UNIX", unit)   # sd_journal_stream_fd() connects to journald's socket
        build = (REPO / "third_party" / "build-freerdp.sh").read_text()
        self.assertIn("-DWITH_SYSTEMD=ON", build)
        self.assertNotIn("WITH_LIBSYSTEMD", build)
        self.assertIn("WINPR_HAVE_JOURNALD_H", build)
        # 3.33.1 passes the define privately to libwinpr: the check reads the library
        self.assertIn("grep -x JOURNALD >/dev/null", build)   # not -q: SIGPIPE + pipefail
        self.assertNotIn("winpr/config.h", build)
        # the appender's fdopen()ed stream is fully buffered without the flush patch
        series = (REPO / "patches" / "freerdp" / "series").read_text()
        self.assertIn("0010-winpr-wlog-journald-appender-flush-after-each-message.patch", series)
        ci = (REPO / ".github" / "workflows" / "packages.yml").read_text()
        self.assertIn("tests/annotate.sh tests/proxy-e2e/run_journald.sh", ci)

    def test_host_name_defaults(self):
        text = (ANSIBLE / "roles" / "common" / "defaults" / "main.yml").read_text()
        # the inventory name first (reverse DNS can give the bare domain), the fact as fallback
        self.assertRegex(text, r"fastrdp_fqdn: >-\n  \{\{ \(inventory_hostname if inventory_hostname is match\(")
        self.assertIn("else ansible_facts.fqdn) | lower }}", text)
        self.assertIn('fastrdp_hostname: "{{ ansible_facts.hostname }}"', text)

    def test_service_accounts_before_the_broker(self):
        # broker.toml names _fastrdp-proxy and, with [web] enabled, _fastrdp-web; the broker
        # resolves both at start (pwd.getpwnam), so they exist before the broker role runs
        # (0.7.0: a fresh host with the web path had a broker that did not start)
        site = (ANSIBLE / "site.yml").read_text()
        self.assertLess(site.index("- role: base\n"), site.index("- role: broker\n"))
        base = (ANSIBLE / "roles" / "base" / "tasks" / "main.yml").read_text()
        web = (ANSIBLE / "roles" / "web_gateway" / "tasks" / "web.yml").read_text()
        for user, sysusers, when in (("_fastrdp-proxy", "fastrdp-proxy-module", None),
                                     ("_fastrdp-web", "fastrdp-webgate", "fastrdp_web_enabled | bool")):
            with self.subTest(user=user):
                # same account as the package's sysusers.d entry (u NAME - "GECOS" HOME SHELL)
                line = next(x for x in (REPO / "debian" / f"{sysusers}.sysusers").read_text().splitlines()
                            if x.startswith("u "))
                m = re.fullmatch(r'u (\S+) - "([^"]*)" (\S+) (\S+)', line)
                self.assertEqual(m.group(1), user)
                task = (f"  ansible.builtin.user:\n    name: {user}\n    comment: {m.group(2)}\n"
                        f"    system: true\n    shell: {m.group(4)}\n    home: {m.group(3)}\n"
                        "    create_home: false\n")
                self.assertIn(task + (f"  when: {when}\n" if when else ""), base)
        self.assertIn(task, web)          # web_gateway keeps the same account for --tags web
        self.assertIn('gateway_user = "_fastrdp-web"',
                      (ANSIBLE / "roles" / "broker" / "templates" / "broker.toml.j2").read_text())

    def test_xsessions_directory_before_wlroots_entries(self):
        # only the X11 desktops' packages create /usr/share/xsessions; copy does not
        tasks = (ANSIBLE / "roles" / "desktops" / "tasks" / "main.yml").read_text()
        self.assertLess(tasks.index("    path: /usr/share/xsessions\n    state: directory"),
                        tasks.index('dest: "/usr/share/xsessions/fastrdp-{{ item }}.desktop"'))

    def test_web_gateway_removed_when_disabled(self):
        # fastrdp_web_enabled true -> false stops the gateway; a "when" on the role in site.yml
        # would skip the teardown and the role's handlers
        site = (ANSIBLE / "site.yml").read_text()
        entry = site.split("- role: web_gateway", 1)[1].split("\n    - role:", 1)[0]
        self.assertNotIn("when:", entry)
        role = ANSIBLE / "roles" / "web_gateway"
        main = (role / "tasks" / "main.yml").read_text()
        self.assertIn("import_tasks: web.yml\n  when: fastrdp_web_enabled | bool\n", main)
        self.assertIn("import_tasks: web_absent.yml\n  when: not fastrdp_web_enabled | bool\n", main)
        absent = (role / "tasks" / "web_absent.yml").read_text()
        for path in ("/etc/nginx/sites-enabled/fastrdp-web.conf", "/etc/nftables.d/fastrdp-web.nft",
                     '"/etc/containers/systemd/{{ item }}"'):
            self.assertIn(f"    path: {path}\n    state: absent\n", absent)
        self.assertIn("import_tasks: kdcproxy_absent.yml", absent)
        self.assertIn("name: fastrdp-webgate.service\n    state: stopped\n    enabled: false\n", absent)
        # units only if installed: a no-op on hosts that never had the web path
        self.assertEqual(absent.count("in ansible_facts.services"), 2)
        # packages and data stay
        self.assertNotIn("ansible.builtin.apt", absent)
        self.assertNotRegex(absent, r"path: \"?/etc/fastrdp/")
        # the reload copes with nginx stopped or not installed
        handlers = (role / "handlers" / "main.yml").read_text()
        block = handlers.split("- name: Reload nginx\n", 1)[1].split("\n- name:", 1)[0]
        self.assertIn("argv: [systemctl, try-reload-or-restart, nginx.service]", block)
        self.assertIn("failed_when: fastrdp_nginx_reload.rc not in [0, 5]", block)

    def test_restarts_for_changed_certificates(self):
        role = ANSIBLE / "roles" / "web_gateway"
        web = (role / "tasks" / "web.yml").read_text()
        # nginx serves the front certificate the fingerprint is taken from
        self.assertIn("dest: /etc/fastrdp/front.fingerprint", web.split("notify: [Restart fastrdp-webgate, Reload nginx]")[0]
                      .rsplit("- name:", 1)[1])
        # the webgate reads the IdP CA once
        idp = web.split("dest: /etc/fastrdp/webgate-idp-ca.pem", 1)[1].split("\n- name:", 1)[0]
        self.assertIn("notify: Restart fastrdp-webgate", idp)
        # the broker reads the privacyIDEA CA once: its checksum is in broker.toml
        broker = (ANSIBLE / "roles" / "broker" / "tasks" / "main.yml").read_text()
        self.assertLess(broker.index("path: /etc/fastrdp/privacyidea-ca.pem"), broker.index("src: broker.toml.j2"))
        self.assertIn("fastrdp_broker_pi_ca.stat.checksum",
                      (ANSIBLE / "roles" / "broker" / "templates" / "broker.toml.j2").read_text())
        # first start of a container pulls the image
        for quadlet in ("fastrdp-guacd.container.j2", "fastrdp-guacamole.container.j2"):
            text = (role / "templates" / quadlet).read_text()
            self.assertIn("TimeoutStartSec=900\n", text.split("[Service]", 1)[1].split("\n[", 1)[0])

    def test_front_key_never_in_the_output(self):
        # copy shows the file with --diff and the result with -v: the private key gets neither
        tasks = (ANSIBLE / "roles" / "base" / "tasks" / "main.yml").read_text()
        blocks = [b for b in tasks.split("\n- name: ") if "fastrdp_front_key_src" in b]
        self.assertEqual(len(blocks), 1, "one task copies the provided key")
        self.assertIn("dest: /etc/fastrdp/front.key\n", blocks[0])
        self.assertIn("\n  no_log: true\n", blocks[0])
        self.assertIn("\n  diff: false\n", blocks[0])
        self.assertIn("notify: Try-restart fastrdp-proxy", blocks[0])

    def test_source_builds_keyed_by_a_stamp(self):
        # "when: <copy> is changed" is true only once: a failed build, or a run that ended
        # between copy and build, was never repeated. A stamp written after the install is.
        for role, key, stamp in (
                ("broker", "fastrdp_pam_build_key", ".installed-{{ fastrdp_pam_build_key }}"),
                ("freerdp_proxy", "fastrdp_proxy_module_build_key",
                 "{{ fastrdp_freerdp_prefix }}/.fastrdp-proxy-module-{{ fastrdp_proxy_module_build_key }}")):
            with self.subTest(role=role):
                tasks = (ANSIBLE / "roles" / role / "tasks" / "main.yml").read_text()
                build = tasks.split("- name: Build and install", 1)[1].split("\n    - name:", 1)[0]
                self.assertRegex(build, r"when: not fastrdp_\w+_stamp\.stat\.exists")
                self.assertNotRegex(build, r"when: fastrdp_\w+_src is changed")
                # the stamp is the last step of the build, after the install
                self.assertLess(build.index("install"), build.index('touch "' + stamp))
                self.assertIn("set -e\n", build)
                self.assertIn(stamp + '"\n      register:', tasks.replace("path: \"/usr/local/src/fastrdp/pam_fastrdp_token/", "path: \""))
                self.assertNotIn("register: fastrdp_pam_src", tasks)
                self.assertNotIn("register: fastrdp_plugin_src", tasks)
                defs = tasks + (ANSIBLE / "roles" / role / "defaults" / "main.yml").read_text() \
                    if (ANSIBLE / "roles" / role / "defaults" / "main.yml").exists() else tasks
                self.assertRegex(defs, r"(?m)^\s*" + key + r": >-$")
        # a FreeRDP rebuild replaces the prefix and the module in it
        proxy = (ANSIBLE / "roles" / "freerdp_proxy" / "tasks" / "main.yml").read_text()
        self.assertIn("when: not fastrdp_plugin_stamp.stat.exists or fastrdp_freerdp_built is changed", proxy)

    def test_apt_key_follows_the_keyring_package(self):
        # A downloaded key file is never refreshed (get_url without force), so an extended
        # expiry or a new signing key would not reach the host: the source is signed by
        # the key of fastrdp-archive-keyring, which is kept at the latest version.
        repo = (ANSIBLE / "roles" / "base" / "tasks" / "apt_repo.yml").read_text()
        self.assertIn("fastrdp_apt_packaged_key: /usr/share/keyrings/fast-rdp-server-archive-keyring.asc", repo)
        self.assertEqual((REPO / "debian" / "fastrdp-archive-keyring.install").read_text().split(),
                         ["packaging/apt/fast-rdp-server-archive-keyring.asc", "usr/share/keyrings/"])
        keyring = repo.split("- name: APT repository - keyring package", 1)[1].split("\n    - name:", 1)[0]
        self.assertIn("name: fastrdp-archive-keyring\n", keyring)
        self.assertIn("state: latest\n", keyring)
        # bootstrap: download, source, lists, then the package, then the packaged key
        order = ["- name: APT repository - signing key (bootstrap", "- name: APT repository - source\n",
                 "- name: APT repository - refresh package lists", "- name: APT repository - keyring package",
                 "- name: APT repository - source signed by the packaged key",
                 "- name: APT repository - no downloaded key next to the packaged one"]
        self.assertEqual([repo.index(o) for o in order], sorted(repo.index(o) for o in order))
        download = repo.split(order[0], 1)[1].split("\n    - name:", 1)[0]
        self.assertIn("when: fastrdp_apt_bootstrap\n", download)
        self.assertIn('force: "{{ fastrdp_apt_key_refresh | bool }}"', download)
        self.assertIn('checksum: "{{ fastrdp_apt_key_checksum | default(omit, true) }}"', download)
        self.assertRegex((ANSIBLE / "roles" / "base" / "defaults" / "main.yml").read_text(),
                         r"(?m)^fastrdp_apt_key_refresh: false$")
        # the keyring package's postinst leaves the role's source alone (same file name)
        self.assertIn('[ ! -e "$SOURCES" ]', (REPO / "debian" / "fastrdp-archive-keyring.postinst").read_text())
        self.assertIn("SOURCES=$DPKG_ROOT/etc/apt/sources.list.d/fast-rdp-server.sources",
                      (REPO / "debian" / "fastrdp-archive-keyring.postinst").read_text())
        self.assertIn("dest: /etc/apt/sources.list.d/fast-rdp-server.sources", repo)

    def test_generated_secrets_are_complete_or_absent(self):
        web = (ANSIBLE / "roles" / "web_gateway" / "tasks" / "web.yml").read_text()
        gen = web.split("- name: Generate secrets once", 1)[1].split("\n- name:", 1)[0]
        self.assertNotIn("creates:", gen)       # would keep an empty file for good
        self.assertIn("[ ! -s {{ item.path }} ] || exit 0\n", gen)
        self.assertLess(gen.index("> {{ item.path }}.tmp"), gen.index("mv {{ item.path }}.tmp {{ item.path }}"))
        self.assertIn("umask 077", gen)

    def test_join_account_tickets_in_a_private_ccache(self):
        # kinit as the join account: never into root's default cache, and destroyed
        # also when a later command fails
        for name in ("ipa.yml", "ad.yml"):
            tasks = (ANSIBLE / "roles" / "identity" / "tasks" / name).read_text()
            blocks = [b for b in tasks.split("\n- name: ") if 'echo "$JOIN_PW" | kinit' in b]
            self.assertTrue(blocks or name == "ad.yml")
            for b in blocks:
                with self.subTest(file=name, task=b.splitlines()[0]):
                    self.assertRegex(b, r'KRB5CCNAME="FILE:\$dir/cc"|kinit -c "FILE:\$dir/cc"')
                    self.assertRegex(b, r"trap 'kdestroy -q[^']*rm -rf \"\$dir\"' EXIT")
                    self.assertLess(b.index("trap "), b.index('echo "$JOIN_PW" | kinit'))


if __name__ == "__main__":
    unittest.main()
