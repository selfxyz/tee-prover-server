#!/bin/bash

source "$(dirname "${BASH_SOURCE[0]}")/constants.sh"

circuits=(
  "register_aadhaar:self-ceremony-zkeys:gcp"
  "register_kyc:register-kyc-fix-nullifier:gcp"
  "register_sha1_sha1_sha1_rsa_64321_4096:self-ceremony-zkeys:gcp"
  "register_sha1_sha1_sha1_ecdsa_brainpoolP224r1:self-ceremony-zkeys:gcp"
  "register_sha1_sha1_sha1_ecdsa_secp256r1:self-ceremony-zkeys:gcp"
  "register_sha256_sha1_sha1_rsa_65537_4096:self-ceremony-zkeys:gcp"
  "register_sha1_sha1_sha1_rsa_65537_4096:self-ceremony-zkeys:gcp"
  "register_sha1_sha256_sha256_rsa_65537_4096:self-ceremony-zkeys:gcp"
  "register_sha224_sha224_sha224_ecdsa_brainpoolP224r1:self-ceremony-zkeys:gcp"
  "register_sha256_sha224_sha224_ecdsa_secp224r1:self-ceremony-zkeys:gcp"
  "register_sha256_sha256_sha224_ecdsa_secp224r1:self-ceremony-zkeys:gcp"
  "register_sha256_sha256_sha256_ecdsa_brainpoolP256r1:self-ceremony-zkeys:gcp"
  "register_sha256_sha256_sha256_ecdsa_brainpoolP384r1:self-ceremony-zkeys:gcp"
  "register_sha256_sha256_sha256_ecdsa_secp256r1:self-ceremony-zkeys:gcp"
  "register_sha256_sha256_sha256_ecdsa_secp384r1:self-ceremony-zkeys:gcp"
  "register_sha256_sha256_sha256_rsa_3_4096:self-ceremony-zkeys:gcp"
  "register_sha256_sha256_sha256_rsa_65537_4096:self-ceremony-zkeys:gcp"
  "register_sha256_sha256_sha256_rsapss_3_32_2048:self-ceremony-zkeys:gcp"
  "register_sha256_sha256_sha256_rsapss_65537_32_2048:self-ceremony-zkeys:gcp"
  "register_sha256_sha256_sha256_rsapss_65537_32_3072:self-ceremony-zkeys:gcp"
  "register_sha256_sha256_sha256_rsapss_65537_32_4096:self-ceremony-zkeys:gcp"
  "register_sha256_sha256_sha256_rsapss_65537_64_2048:self-ceremony-zkeys:gcp"
  "register_id_sha512_sha512_sha256_rsapss_65537_32_2048:self-ceremony-zkeys:gcp"
  "register_sha384_sha384_sha384_ecdsa_brainpoolP384r1:self-ceremony-zkeys:gcp"
  "register_sha384_sha384_sha384_ecdsa_brainpoolP512r1:self-ceremony-zkeys:gcp"
  "register_sha384_sha384_sha384_ecdsa_secp384r1:self-ceremony-zkeys:gcp"
  "register_sha512_sha512_sha256_rsapss_65537_32_2048:self-ceremony-zkeys:gcp"
  "register_sha384_sha384_sha384_rsapss_65537_48_2048:self-ceremony-zkeys:gcp"
  "register_sha512_sha512_sha256_rsa_65537_4096:self-ceremony-zkeys:gcp"
  "register_sha512_sha512_sha512_ecdsa_brainpoolP512r1:self-ceremony-zkeys:gcp"
  "register_sha512_sha512_sha512_ecdsa_secp521r1:self-ceremony-zkeys:gcp"
  "register_sha512_sha512_sha512_rsa_65537_4096:self-ceremony-zkeys:gcp"
  "register_sha512_sha512_sha512_rsapss_65537_64_2048:self-ceremony-zkeys:gcp"
  "register_id_sha1_sha1_sha1_ecdsa_brainpoolP224r1:self-ceremony-zkeys:gcp"
  "register_id_sha1_sha1_sha1_ecdsa_secp256r1:self-ceremony-zkeys:gcp"
  "register_id_sha1_sha1_sha1_rsa_65537_4096:self-ceremony-zkeys:gcp"
  "register_id_sha1_sha256_sha256_rsa_65537_4096:self-ceremony-zkeys:gcp"
  "register_id_sha224_sha224_sha224_ecdsa_brainpoolP224r1:self-ceremony-zkeys:gcp"
  "register_id_sha256_sha224_sha224_ecdsa_secp224r1:self-ceremony-zkeys:gcp"
  "register_id_sha256_sha256_sha224_ecdsa_secp224r1:self-ceremony-zkeys:gcp"
  "register_id_sha256_sha256_sha256_ecdsa_brainpoolP256r1:self-ceremony-zkeys:gcp"
  "register_id_sha256_sha256_sha256_ecdsa_brainpoolP384r1:self-ceremony-zkeys:gcp"
  "register_id_sha256_sha256_sha256_ecdsa_secp256r1:self-ceremony-zkeys:gcp"
  "register_id_sha256_sha256_sha256_ecdsa_secp384r1:self-ceremony-zkeys:gcp"
  "register_id_sha256_sha256_sha256_rsa_3_4096:self-ceremony-zkeys:gcp"
  "register_id_sha256_sha256_sha256_rsa_65537_4096:self-ceremony-zkeys:gcp"
  "register_id_sha256_sha256_sha256_rsapss_3_32_2048:self-ceremony-zkeys:gcp"
  "register_id_sha256_sha256_sha256_rsapss_65537_32_2048:self-ceremony-zkeys:gcp"
  "register_id_sha256_sha256_sha256_rsapss_65537_32_3072:self-ceremony-zkeys:gcp"
  "register_id_sha256_sha256_sha256_rsapss_65537_64_2048:self-ceremony-zkeys:gcp"
  "register_id_sha384_sha384_sha384_ecdsa_brainpoolP384r1:self-ceremony-zkeys:gcp"
  "register_id_sha384_sha384_sha384_ecdsa_brainpoolP512r1:self-ceremony-zkeys:gcp"
  "register_id_sha384_sha384_sha384_ecdsa_secp384r1:self-ceremony-zkeys:gcp"
  "register_id_sha384_sha384_sha384_rsapss_65537_48_2048:self-ceremony-zkeys:gcp"
  "register_id_sha512_sha512_sha256_rsa_65537_4096:self-ceremony-zkeys:gcp"
  "register_id_sha512_sha512_sha512_ecdsa_brainpoolP512r1:self-ceremony-zkeys:gcp"
  "register_id_sha512_sha512_sha512_ecdsa_secp521r1:self-ceremony-zkeys:gcp"
  "register_id_sha512_sha512_sha512_rsa_65537_4096:self-ceremony-zkeys:gcp"
  "register_id_sha512_sha512_sha512_rsapss_65537_64_2048:self-ceremony-zkeys:gcp"
  "vc_and_disclose:self-ceremony-zkeys:gcp"
  "vc_and_disclose_id:self-ceremony-zkeys:gcp"
  "vc_and_disclose_aadhaar:self-ceremony-zkeys:gcp"
  "vc_and_disclose_kyc:trusted-setup-kyc:gcp"
  "dsc_sha256_rsa_107903_4096:self-ceremony-zkeys:gcp"
  "dsc_sha256_rsa_122125_4096:self-ceremony-zkeys:gcp"
  "dsc_sha256_rsa_130689_4096:self-ceremony-zkeys:gcp"
  "dsc_sha256_rsa_56611_4096:self-ceremony-zkeys:gcp"
  "dsc_sha1_ecdsa_brainpoolP256r1:self-ceremony-zkeys:gcp"
  "dsc_sha1_ecdsa_secp256r1:self-ceremony-zkeys:gcp"
  "dsc_sha1_rsa_65537_4096:self-ceremony-zkeys:gcp"
  "dsc_sha256_ecdsa_brainpoolP256r1:self-ceremony-zkeys:gcp"
  "dsc_sha256_ecdsa_brainpoolP384r1:self-ceremony-zkeys:gcp"
  "dsc_sha256_ecdsa_secp256r1:self-ceremony-zkeys:gcp"
  "dsc_sha256_ecdsa_secp384r1:self-ceremony-zkeys:gcp"
  "dsc_sha256_ecdsa_secp521r1:self-ceremony-zkeys:gcp"
  "dsc_sha256_rsa_65537_4096:self-ceremony-zkeys:gcp"
  "dsc_sha256_rsapss_3_32_3072:self-ceremony-zkeys:gcp"
  "dsc_sha256_rsapss_65537_32_3072:self-ceremony-zkeys:gcp"
  "dsc_sha256_rsapss_65537_32_4096:self-ceremony-zkeys:gcp"
  "dsc_sha384_rsapss_65537_48_3072:self-ceremony-zkeys:gcp"
  "dsc_sha384_ecdsa_brainpoolP384r1:self-ceremony-zkeys:gcp"
  "dsc_sha384_ecdsa_brainpoolP512r1:self-ceremony-zkeys:gcp"
  "dsc_sha384_ecdsa_secp384r1:self-ceremony-zkeys:gcp"
  "dsc_sha512_ecdsa_brainpoolP512r1:self-ceremony-zkeys:gcp"
  "dsc_sha512_ecdsa_secp521r1:self-ceremony-zkeys:gcp"
  "dsc_sha512_rsa_65537_4096:self-ceremony-zkeys:gcp"
  "dsc_sha512_rsapss_65537_64_4096:self-ceremony-zkeys:gcp"
)

# Circuits present in every image variant (see ALWAYS_CIRCUITS in
# constants.sh) get their bucket looked up here and are fed through the same
# download_zkey logic as everything else above. They carry a 4th "required" field:
# for these entries a bucket that yields no .zkey is FATAL rather than a skip,
# because every image variant COPYs the result and the server panics at boot without
# it. Without that, a wrong bucket string produced a green artifact job and a COPY
# failure partway through seven image builds.
for always_circuit in "${ALWAYS_CIRCUITS[@]}"; do
  case "$always_circuit" in
    gcp_jwt_verifier)
      circuits+=("gcp_jwt_verifier:ecdsa-fix-plus-jwt:gcp:required")
      ;;
    *)
      echo "No bucket mapping for always-present circuit: $always_circuit" >&2
      exit 1
      ;;
  esac
done

download_zkey() {
  circuit_with_path="$1"
  
  # Parse circuit:bucket_name:provider format
  circuit=$(echo "$circuit_with_path" | cut -d':' -f1)
  bucket_name=$(echo "$circuit_with_path" | cut -d':' -f2)
  provider=$(echo "$circuit_with_path" | cut -d':' -f3)
  # Optional 4th field: "required" means an empty result is fatal, not a skip.
  required=$(echo "$circuit_with_path" | cut -d':' -f4)
  
  # Every zkey lives in GCS. The S3 ceremony buckets were copied to
  # gs://self-ceremony-zkeys on 2026-11-30 (sizes and S3 ETags verified), and the
  # build no longer installs the AWS CLI, so anything else is an error.
  if [[ "$provider" != "gcp" ]]; then
    echo "FATAL: $circuit has provider '${provider:-<none>}'; only gcp is supported" >&2
    exit 1
  fi
  
  circuit_lc=$(echo "$circuit" | tr '[:upper:]' '[:lower:]')
  
  if [[ "$provider" == "gcp" ]]; then
    circuit_path="gs://${bucket_name}/circuits/${circuit_lc}/contributions/"
    
    latest_file=$(gsutil ls "$circuit_path" | grep '\.zkey$' | sort | tail -n 1 | xargs basename)
    
    if [[ -z "$latest_file" ]]; then
      if [[ "$required" == "required" ]]; then
        # Non-zero exit inside `bash -c` makes xargs return 123, which fails the
        # calling CI step — the loud failure this circuit's absence deserves.
        echo "FATAL: no .zkey found for required circuit $circuit at $circuit_path" >&2
        exit 1
      fi
      echo "No .zkey found for $circuit — skipping." >&2
      return
    fi
    
    gs_url="${circuit_path}${latest_file}"
    fixed_filename=$(echo "$latest_file" | sed -E 's/brainpoolp([0-9]+r1)/brainpoolP\1/g')
    base_name=$(echo "$fixed_filename" | sed -E 's/_0000[0-9]+\.zkey$/.zkey/')
    
    echo "Downloading $gs_url -> $base_name"
    gsutil cp "$gs_url" "$base_name"
  fi
}

export -f download_zkey

# Feed all circuits into xargs with parallelism
printf "%s\n" "${circuits[@]}" | xargs -n 1 -P 8 -I {} bash -c 'download_zkey "$@"' _ {}
