"""
OCI Always Free A1 "sniper".

Keeps trying to launch a VM.Standard.A1.Flex instance until Oracle has capacity,
then emails you the details. Designed to run from GitHub Actions on a cron, but
works the same on any Linux box.

SAFE FOR PUBLIC REPOS: GitHub Actions logs of a public repo are public, so this
script never prints OCIDs, IPs, emails or names of your resources. Everything
it logs goes through redact(), and the sensitive details are sent only by email.

All configuration comes from environment variables (see README.md).
"""

import os
import re
import smtplib
import sys
import time
from email.message import EmailMessage

import oci

IN_GITHUB = os.environ.get("GITHUB_ACTIONS") == "true"

# --------------------------------------------------------------------------- #
# Redaction - nothing identifying may reach the (public) log
# --------------------------------------------------------------------------- #

_REDACT_PATTERNS = [
    (re.compile(r"ocid1\.[A-Za-z0-9._-]+"), "ocid1.***"),
    (re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b"), "x.x.x.x"),
    (re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+"), "***@***"),
    (re.compile(r"\b[A-Za-z0-9]{4}:[A-Z]{2}-[A-Z]+-\d-(AD-\d)\b"), r"****:\1"),
    (re.compile(r"(?:[0-9a-f]{2}:){15}[0-9a-f]{2}", re.I), "**:**"),
    (re.compile(r"-----BEGIN[\s\S]*?-----END[^-]*-----"), "[private key]"),
    (re.compile(r"https?://\S+"), "[url]"),  # SDK errors embed OCIDs in URLs
]


def redact(text):
    text = str(text)
    for pattern, repl in _REDACT_PATTERNS:
        text = pattern.sub(repl, text)
    return text


def mask(value):
    """Ask GitHub to mask a value we discovered at runtime (belt and braces)."""
    if IN_GITHUB and value:
        print(f"::add-mask::{value}", flush=True)


def log(msg):
    print(f"[{time.strftime('%H:%M:%S')}] {redact(msg)}", flush=True)


def fail(msg):
    log(f"ERROR: {msg}")
    sys.exit(1)


def describe_error(err):
    """Short, safe description of an OCI ServiceError (its str() leaks OCIDs)."""
    return redact(f"HTTP {err.status} {err.code}: {err.message}")


# --------------------------------------------------------------------------- #
# Config
# --------------------------------------------------------------------------- #


def env(name, default=None, required=False):
    value = os.environ.get(name, "").strip()
    if not value:
        if required:
            fail(f"Missing required setting: {name}")
        return default
    return value


def parse_shapes(raw):
    """'2:12,1:6' -> [(2.0, 12.0), (1.0, 6.0)]"""
    shapes = []
    try:
        for part in raw.split(","):
            if part.strip():
                ocpus, mem = part.strip().split(":")
                shapes.append((float(ocpus), float(mem)))
    except ValueError:
        fail("SHAPE_CONFIGS must look like '2:12,1:6'")
    if not shapes:
        fail("SHAPE_CONFIGS is empty")
    return shapes


TENANCY = env("OCI_TENANCY_OCID", required=True)
OCI_CONFIG = {
    "user": env("OCI_USER_OCID", required=True),
    "tenancy": TENANCY,
    "fingerprint": env("OCI_FINGERPRINT", required=True),
    "key_content": env("OCI_PRIVATE_KEY", required=True),
    "region": env("OCI_REGION", "ap-mumbai-1"),
}
if env("OCI_KEY_PASSPHRASE"):
    OCI_CONFIG["pass_phrase"] = env("OCI_KEY_PASSPHRASE")

COMPARTMENT = env("OCI_COMPARTMENT_OCID", TENANCY)
SSH_PUBLIC_KEY = env("SSH_PUBLIC_KEY", required=True)
if "PRIVATE KEY" in SSH_PUBLIC_KEY or not SSH_PUBLIC_KEY.startswith(("ssh-", "ecdsa-")):
    fail("SSH_PUBLIC_KEY must be the contents of your .pub file (starts with 'ssh-rsa'). "
         "It looks like a private key was pasted - never use the private key here.")

SUBNET_OCID = env("OCI_SUBNET_OCID")                  # auto-detected if empty
IMAGE_OCID = env("OCI_IMAGE_OCID")                    # auto-detected if empty
AVAILABILITY_DOMAIN = env("OCI_AVAILABILITY_DOMAIN")  # auto-detected if empty

SHAPE = env("SHAPE", "VM.Standard.A1.Flex")
# Tried in order on every attempt: biggest free size first, then smaller ones.
SHAPE_CONFIGS = parse_shapes(env("SHAPE_CONFIGS", "2:12,1:6"))
# Fixed shapes (e.g. VM.Standard.E2.1.Micro) take no size; try them once per attempt.
IS_FLEX = SHAPE.endswith(".Flex")
if not IS_FLEX:
    SHAPE_CONFIGS = [(0, 0)]
BOOT_VOLUME_GB = int(env("BOOT_VOLUME_GB", "100"))
DISPLAY_NAME = env("DISPLAY_NAME", "free-arm-server")
OS_NAME = env("OS_NAME", "Canonical Ubuntu")
OS_VERSION = env("OS_VERSION", "24.04")

RETRY_INTERVAL = int(env("RETRY_INTERVAL_SECONDS", "60"))
RUN_MINUTES = float(env("RUN_MINUTES", "25"))  # how long one run keeps trying

SMTP_HOST = env("SMTP_HOST", "smtp.gmail.com")
SMTP_PORT = int(env("SMTP_PORT", "465"))
SMTP_USER = env("SMTP_USER")
SMTP_PASS = env("SMTP_PASS")
EMAIL_TO = env("EMAIL_TO", SMTP_USER)

NO_RETRY = oci.retry.NoneRetryStrategy()

# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def set_github_output(key, value):
    path = os.environ.get("GITHUB_OUTPUT")
    if path:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(f"{key}={value}\n")


def send_email(subject, body):
    if not (SMTP_USER and SMTP_PASS and EMAIL_TO):
        log("Email not configured (SMTP_USER / SMTP_PASS / EMAIL_TO) - skipping email.")
        return
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = SMTP_USER
    msg["To"] = EMAIL_TO
    msg.set_content(body)
    try:
        if SMTP_PORT == 465:
            with smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, timeout=30) as s:
                s.login(SMTP_USER, SMTP_PASS)
                s.send_message(msg)
        else:
            with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=30) as s:
                s.starttls()
                s.login(SMTP_USER, SMTP_PASS)
                s.send_message(msg)
        log("Email sent.")
    except Exception as exc:  # never let email failure hide a created instance
        log(f"Email failed: {type(exc).__name__}: {exc}")


def is_capacity_error(err):
    return "capacity" in f"{err.code} {err.message}".lower()


def find_existing_instance(compute):
    instances = oci.pagination.list_call_get_all_results(
        compute.list_instances, compartment_id=COMPARTMENT, display_name=DISPLAY_NAME
    ).data
    for inst in instances:
        if inst.lifecycle_state not in ("TERMINATED", "TERMINATING"):
            return inst
    return None


def pick_availability_domain(identity):
    if AVAILABILITY_DOMAIN:
        return AVAILABILITY_DOMAIN
    ads = identity.list_availability_domains(compartment_id=TENANCY).data
    if not ads:
        fail("No availability domains found - check region / credentials.")
    mask(ads[0].name)
    return ads[0].name


def pick_subnet(network):
    """Select and validate a public subnet with an Internet Gateway route."""
    if SUBNET_OCID:
        try:
            subnet = network.get_subnet(SUBNET_OCID).data
        except oci.exceptions.ServiceError as err:
            fail("Unable to read OCI_SUBNET_OCID: " + describe_error(err))
    else:
        subnets = oci.pagination.list_call_get_all_results(
            network.list_subnets, compartment_id=COMPARTMENT, lifecycle_state="AVAILABLE"
        ).data
        candidates = [
            s for s in subnets
            if s.lifecycle_state == "AVAILABLE" and not s.prohibit_public_ip_on_vnic
        ]
        subnet = next(
            (s for s in candidates if has_internet_route(network, s.route_table_id)),
            None,
        )
        if subnet is None:
            fail(
                "No public subnet with an Internet Gateway route was found. "
                "Check the VCN, subnet access, route table, and Internet Gateway."
            )

    if subnet.lifecycle_state != "AVAILABLE":
        fail("The configured subnet is not AVAILABLE.")
    if subnet.compartment_id != COMPARTMENT:
        fail("OCI_SUBNET_OCID is not in OCI_COMPARTMENT_OCID.")
    if subnet.prohibit_public_ip_on_vnic:
        fail("The configured subnet prohibits public IPv4 assignment.")
    if not has_internet_route(network, subnet.route_table_id):
        fail("The configured subnet route table has no 0.0.0.0/0 Internet Gateway route.")

    log("Configured public subnet and Internet Gateway route verified.")
    mask(subnet.id)
    return subnet.id


def has_internet_route(network, route_table_id):
    try:
        rules = network.get_route_table(route_table_id).data.route_rules or []
    except oci.exceptions.ServiceError:
        return False
    return any(r.network_entity_id and r.network_entity_id.startswith("ocid1.internetgateway")
               and r.destination == "0.0.0.0/0" for r in rules)


def pick_image(compute):
    if IMAGE_OCID:
        return IMAGE_OCID
    images = compute.list_images(
        compartment_id=COMPARTMENT,
        operating_system=OS_NAME,
        operating_system_version=OS_VERSION,
        shape=SHAPE,
        sort_by="TIMECREATED",
        sort_order="DESC",
    ).data
    preferred = [i for i in images if "minimal" not in i.display_name.lower()
                 and "gpu" not in i.display_name.lower()]
    chosen = (preferred or images or [None])[0]
    if chosen is None:
        fail(f"No image found for {OS_NAME} {OS_VERSION} on {SHAPE}. Set OCI_IMAGE_OCID.")
    log(f"Using image: {chosen.display_name}")  # public Oracle image name, not secret
    return chosen.id


def public_ip_details(compute, network, instance_id):
    """Return (public_ip, subnet_id) for an attached VNIC, or (None, None)."""
    atts = compute.list_vnic_attachments(
        compartment_id=COMPARTMENT, instance_id=instance_id
    ).data
    for att in atts:
        if att.lifecycle_state == "ATTACHED":
            vnic = network.get_vnic(att.vnic_id).data
            if vnic.public_ip:
                return vnic.public_ip, vnic.subnet_id
    return None, None


def wait_for_public_ip(compute, network, instance_id, timeout=120):
    """Allow OCI a short period to publish the VNIC's ephemeral public IPv4."""
    end = time.time() + timeout
    while time.time() < end:
        ip, subnet_id = public_ip_details(compute, network, instance_id)
        if ip:
            return ip, subnet_id
        time.sleep(10)
    return None, None


def wait_until_running(compute, instance_id, timeout=600):
    end = time.time() + timeout
    state = None
    while time.time() < end:
        state = compute.get_instance(instance_id).data.lifecycle_state
        if state in ("RUNNING", "TERMINATED", "TERMINATING"):
            return state
        time.sleep(10)
    return state


def instance_matches_requested_shape(instance):
    if instance.shape != SHAPE:
        return False
    if not IS_FLEX:
        return True
    config = getattr(instance, "shape_config", None)
    if config is None or not SHAPE_CONFIGS:
        return False
    requested_ocpus, requested_memory = SHAPE_CONFIGS[0]
    actual_ocpus = getattr(config, "ocpus", None)
    actual_memory = getattr(config, "memory_in_gbs", None)
    if actual_ocpus is None or actual_memory is None:
        return False
    return (
        abs(float(actual_ocpus) - requested_ocpus) < 0.01
        and abs(float(actual_memory) - requested_memory) < 0.01
    )


def instance_size_label(instance):
    if IS_FLEX and getattr(instance, "shape_config", None):
        config = instance.shape_config
        return f"{config.ocpus:g} OCPU/{config.memory_in_gbs:g} GB"
    return "fixed size"


def confirm_instance_ready(compute, network, instance, expected_subnet_id):
    """
    Mark done only after confirming RUNNING, requested shape, and public IPv4
    attached to the expected public subnet.
    """
    current = compute.get_instance(instance.id).data
    if current.lifecycle_state != "RUNNING":
        log(
            f"Instance is {current.lifecycle_state}, not RUNNING. "
            "The workflow will remain enabled and will check again."
        )
        return False

    if not instance_matches_requested_shape(current):
        log(
            "An instance with the configured name exists, but its shape "
            "does not match the requested configuration. No duplicate was launched."
        )
        send_email(
            "OCI sniper: existing instance needs review",
            f"An instance named {DISPLAY_NAME} exists but does not match "
            f"the requested shape {SHAPE}. The workflow was left enabled. "
            "Review the instance in the OCI Console before retrying.",
        )
        return False

    public_ip, attached_subnet_id = wait_for_public_ip(
        compute, network, current.id
    )
    if not public_ip:
        log(
            "Instance is RUNNING but no public IPv4 is attached yet. "
            "The workflow will remain enabled; check the subnet/VNIC in OCI."
        )
        send_email(
            "OCI sniper: instance has no public IPv4 yet",
            f"The instance {DISPLAY_NAME} is RUNNING, but OCI did not return "
            "a public IPv4 address after waiting. The workflow was left enabled. "
            "Check that its VNIC uses the public subnet and that public IP "
            "assignment is permitted.",
        )
        return False

    if expected_subnet_id and attached_subnet_id != expected_subnet_id:
        log(
            "A public IPv4 exists, but the instance VNIC is attached to a "
            "different subnet than OCI_SUBNET_OCID. Workflow remains enabled."
        )
        return False

    size_label = instance_size_label(current)
    mask(current.id)
    mask(public_ip)
    log(
        f"SUCCESS: verified RUNNING instance, requested shape, and public IPv4 "
        f"({size_label}). Sensitive connection details are sent only by email."
    )
    send_email(
        "OCI instance ready - public IPv4 verified",
        f"Your Oracle Cloud instance is ready.\n\n"
        f"Name:      {DISPLAY_NAME}\n"
        f"Shape:     {SHAPE} ({size_label})\n"
        f"Region:    {OCI_CONFIG['region']}\n"
        f"State:     RUNNING\n"
        f"Public IP: {public_ip}\n"
        f"OCID:      {current.id}\n\n"
        f"Connect from Windows PowerShell with:\n"
        f'ssh -i "$env:USERPROFILE\\.ssh\\oracle_sniper" ubuntu@{public_ip}\n'
        f"(For Oracle Linux images, use the username 'opc' instead of 'ubuntu'.)\n",
    )
    set_github_output("done", "true")
    return True


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #


def run():
    identity = oci.identity.IdentityClient(OCI_CONFIG)
    compute = oci.core.ComputeClient(OCI_CONFIG)
    network = oci.core.VirtualNetworkClient(OCI_CONFIG)

    ad = pick_availability_domain(identity)
    subnet_id = pick_subnet(network)

    existing = find_existing_instance(compute)
    if existing:
        mask(existing.id)
        log("An instance with the requested display name already exists; verifying it.")
        state = existing.lifecycle_state
        if state not in ("RUNNING", "TERMINATED", "TERMINATING"):
            state = wait_until_running(compute, existing.id)
            existing = compute.get_instance(existing.id).data

        if state in ("TERMINATED", "TERMINATING"):
            log(f"Existing instance is {state}; a new launch attempt may proceed.")
        elif state == "RUNNING":
            confirm_instance_ready(compute, network, existing, subnet_id)
            return
        else:
            log(
                f"Existing instance is still {state or 'in transition'}. "
                "No duplicate launch was attempted; the next scheduled run will recheck."
            )
            return

    image_id = pick_image(compute)
    sizes = ", ".join(f"{o:g} OCPU/{m:g} GB" for o, m in SHAPE_CONFIGS) if IS_FLEX else "fixed size"
    log(f"Region {OCI_CONFIG['region']} | {SHAPE} | trying: {sizes}")

    deadline = time.time() + RUN_MINUTES * 60
    attempt = 0
    while True:
        attempt += 1
        wait = RETRY_INTERVAL
        limit_hits = 0

        for ocpus, mem in SHAPE_CONFIGS:
            size = f"{ocpus:g} OCPU/{mem:g} GB" if IS_FLEX else "fixed size"
            details = oci.core.models.LaunchInstanceDetails(
                compartment_id=COMPARTMENT,
                availability_domain=ad,
                display_name=DISPLAY_NAME,
                shape=SHAPE,
                shape_config=oci.core.models.LaunchInstanceShapeConfigDetails(
                    ocpus=ocpus, memory_in_gbs=mem
                ) if IS_FLEX else None,
                source_details=oci.core.models.InstanceSourceViaImageDetails(
                    image_id=image_id, boot_volume_size_in_gbs=BOOT_VOLUME_GB
                ),
                create_vnic_details=oci.core.models.CreateVnicDetails(
                    subnet_id=subnet_id, assign_public_ip=True
                ),
                metadata={"ssh_authorized_keys": SSH_PUBLIC_KEY},
            )
            try:
                inst = compute.launch_instance(details, retry_strategy=NO_RETRY).data
            except oci.exceptions.ServiceError as err:
                if is_capacity_error(err):
                    log(f"#{attempt} {size}: out of capacity")
                    time.sleep(3)
                    continue
                if err.status == 429:
                    log(f"#{attempt} rate limited (429) - backing off")
                    wait = RETRY_INTERVAL * 3
                    break
                if err.code == "LimitExceeded" or "limit" in (err.message or "").lower():
                    # Quota partly used elsewhere? A smaller size may still fit.
                    log(f"#{attempt} {size}: service limit exceeded")
                    limit_hits += 1
                    if limit_hits == len(SHAPE_CONFIGS):
                        send_email(
                            "OCI sniper stopped: limit exceeded",
                            f"Every size was refused with a limit error:\n{err.message}\n\n"
                            "You probably already use your free A1 quota on another instance.",
                        )
                        # A quota/limit error is not a successful server claim.
                        # Keep the workflow enabled so it can be retried after quota changes.
                        return
                    continue
                raise

            mask(inst.id)
            log(f"Launch accepted with {size}. Waiting for RUNNING...")
            state = wait_until_running(compute, inst.id)
            if state in ("TERMINATED", "TERMINATING"):
                log(f"Instance went to {state}; retrying the configured launch size.")
                continue
            if state != "RUNNING":
                log(
                    f"Instance is still {state or 'in transition'} after the wait. "
                    "No success was reported; the next scheduled run will recheck."
                )
                return

            launched = compute.get_instance(inst.id).data
            confirm_instance_ready(compute, network, launched, subnet_id)
            return

        if time.time() + wait > deadline:
            log(f"No capacity this run ({attempt} attempt(s)). Next scheduled run will retry.")
            return
        time.sleep(wait)


def main():
    # Never let a raw traceback reach the log: OCI errors embed OCIDs and URLs.
    try:
        run()
    except oci.exceptions.ServiceError as err:
        hint = ""
        if err.status in (401, 404):
            hint = " (check OCI_USER_OCID / OCI_TENANCY_OCID / OCI_FINGERPRINT / OCI_PRIVATE_KEY and policies)"
        fail(describe_error(err) + hint)
    except oci.exceptions.InvalidConfig as err:
        fields = err.args[0] if err.args and isinstance(err.args[0], dict) else {}
        fail(f"Invalid OCI config, check these secrets: {', '.join(fields) or 'unknown'}")
    except Exception as err:
        fail(f"{type(err).__name__}: {err}")


if __name__ == "__main__":
    main()
