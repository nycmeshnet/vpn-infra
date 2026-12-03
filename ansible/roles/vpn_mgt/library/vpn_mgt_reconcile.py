#!/usr/bin/python
"""Ansible entry point for vpn_mgt reconciliation."""

DOCUMENTATION = r'''
---
module: vpn_mgt_reconcile
short_description: Plan and reconcile NYC Mesh WireGuard interfaces
options:
  peers:
    description: Validated peers and rendered configuration files.
    required: true
    type: list
    elements: dict
    suboptions:
      name:
        description: Full kernel interface name.
        required: true
        type: str
      address:
        description: Local IPv4 interface address with prefix.
        required: true
        type: str
      mtu:
        description: Interface MTU.
        required: true
        type: int
      config:
        description: Rendered WireGuard configuration with the server private key.
        required: true
        type: str
      definition:
        description: Rendered ifupdown stanza.
        required: true
        type: str
  protected:
    description: Interface names to preserve during retirement.
    type: list
    elements: str
    default: []
  cleanup:
    description: Whether to plan or perform retirement of managed interfaces.
    type: str
    choices: ['off', report, apply]
    default: report
  approved_removals:
    description: Reviewed names excluded from the batch removal threshold.
    type: list
    elements: str
    default: []
  shared_policy:
    description: Rendered IPv4 firewall and BIRD policy to validate and supplement for retained peers.
    type: dict
  bounce_inactive:
    description: Restore missing or bounce inactive interfaces with verified managed files.
    type: bool
    default: false
  report_only:
    description: Perform discovery and planning without making changes.
    type: bool
    default: false
'''

EXAMPLES = r'''
- name: Reconcile the rendered VPN inventory
  vpn_mgt_reconcile:
    peers: "{{ vpn_mgt_rendered_peers }}"
    cleanup: report
'''

RETURN = r'''
shared_policy:
  description: Validated policy including retained peer settings.
  type: dict
  returned: successful normal reconciliation
report:
  description: Planned changes and preserved interfaces, without credential data.
  type: dict
  returned: always
'''

from ansible.module_utils.basic import AnsibleModule


def main():
    module = AnsibleModule(
        argument_spec={
            "peers": {"type": "list", "elements": "dict", "required": True, "options": {
                "name": {"type": "str", "required": True},
                "address": {"type": "str", "required": True},
                "mtu": {"type": "int", "required": True},
                "config": {"type": "str", "required": True, "no_log": True},
                "definition": {"type": "str", "required": True},
            }},
            "protected": {"type": "list", "elements": "str", "default": []},
            "cleanup": {"type": "str", "choices": ["off", "report", "apply"], "default": "report"},
            "approved_removals": {"type": "list", "elements": "str", "default": []},
            "shared_policy": {"type": "dict"},
            "bounce_inactive": {"type": "bool", "default": False},
            "report_only": {"type": "bool", "default": False},
        },
        supports_check_mode=True,
    )
    # Module utilities are bundled for the remote run, after argument validation.
    from ansible.module_utils.vpn_reconcile import (
        ReconcileError,
        Reconciler,
    )
    try:
        reconciler = Reconciler()
        options = {"report_only": module.params["report_only"], "check_mode": module.check_mode}
        if module.params["bounce_inactive"]:
            plan, changed = reconciler.bounce(module.params["peers"], **options)
        else:
            plan, changed = reconciler.reconcile(
                module.params["peers"], module.params["protected"], module.params["cleanup"],
                module.params["approved_removals"], shared_policy=module.params["shared_policy"], **options,
            )
    except ReconcileError as error:
        module.fail_json(msg=str(error), vpn_error=str(error))
    except (OSError, ValueError, KeyError, TypeError, IndexError):
        # Exceptions can contain malformed configuration or tool output, including keys.
        message = "Could not read or update VPN state; check configuration paths, permissions and system tools."
        module.fail_json(msg=message, vpn_error=message)
    if plan.blocked and not (module.params["report_only"] or module.check_mode):
        message = "Reconciliation blocked by conflicts or the removal limit"
        module.fail_json(msg=message, vpn_error=message, report=plan.report)
    module.exit_json(changed=changed, report=plan.report, shared_policy=module.params["shared_policy"])


if __name__ == "__main__":
    main()
