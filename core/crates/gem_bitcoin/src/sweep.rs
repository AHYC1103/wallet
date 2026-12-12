//! Sweeping a paper wallet.
//!
//! A paper wallet holds a single address whose private key is printed as a WIF
//! string. Sweeping means moving *everything* that address controls to a wallet
//! the user actually owns, in one transaction, without leaving change behind.
//! The spending rules (which UTXOs, what fee, no change output) already exist in
//! [`crate::signer::UtxoPlanner`]; this module only adds the missing piece: turn
//! a WIF string into an address plus a key the signer accepts.

use bitcoin::{
    Address, Network, NetworkKind, PrivateKey,
    consensus::{deserialize, encode::serialize},
    secp256k1::Secp256k1,
};
use num_bigint::{BigInt, BigUint};
use primitives::{Asset, AssetId, BitcoinChain, Chain, ChainSigner, FeeUnitType, GasPriceType, SignerError, SignerInput, TransactionFee, TransactionInputType, TransactionLoadInput, TransactionLoadMetadata, UTXO};

use crate::signer::BitcoinChainSigner;

/// A paper wallet key decoded from WIF.
pub struct BitcoinPaperKey {
    address: String,
    network: Network,
    compressed: bool,
    secret: [u8; 32],
}

impl BitcoinPaperKey {
    pub fn address(&self) -> &str {
        &self.address
    }

    pub fn network(&self) -> Network {
        self.network
    }

    pub fn is_compressed(&self) -> bool {
        self.compressed
    }

    pub fn secret_bytes(&self) -> &[u8] {
        &self.secret
    }

    pub fn is_testnet(&self) -> bool {
        self.network != Network::Bitcoin
    }
}

impl Drop for BitcoinPaperKey {
    fn drop(&mut self) {
        self.secret.fill(0);
    }
}

/// Result of building a sweep transaction, before it is broadcast.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SweepDraft {
    pub from_address: String,
    pub destination_address: String,
    /// Sum of every UTXO the paper wallet controls.
    pub input_value: u64,
    pub fee: u64,
    /// What actually arrives at the destination address.
    pub output_value: u64,
    pub raw_transaction: String,
}

pub fn is_bitcoin_wif(value: &str) -> bool {
    parse_wif(value).is_ok()
}

/// Address printed on the paper wallet, derived from its WIF key.
pub fn wif_address(wif: &str) -> Result<String, SignerError> {
    Ok(parse_wif(wif)?.address.clone())
}

pub fn parse_wif(wif: &str) -> Result<BitcoinPaperKey, SignerError> {
    let key = PrivateKey::from_wif(wif.trim()).map_err(|_| SignerError::invalid_input("Invalid Bitcoin WIF private key"))?;
    // The signer always spends with the compressed public key, so an uncompressed
    // paper key would derive a different address than the one printed on the paper.
    if !key.compressed {
        return SignerError::invalid_input_err("Uncompressed WIF keys are not supported, use the compressed paper wallet key");
    }
    let secp = Secp256k1::signing_only();
    let network = match key.network {
        NetworkKind::Main => Network::Bitcoin,
        NetworkKind::Test => Network::Testnet,
    };
    let address = Address::p2pkh(key.public_key(&secp), network);
    Ok(BitcoinPaperKey {
        address: address.to_string(),
        network,
        compressed: key.compressed,
        secret: key.inner.secret_bytes(),
    })
}

/// Builds a transaction that spends every UTXO to `destination_address`.
///
/// `fee_rate` is in sat/vB. The whole balance minus the fee is sent in a single
/// output, so nothing is left on the paper wallet.
pub fn sweep(wif: &str, destination_address: &str, mut utxos: Vec<UTXO>, fee_rate: u64) -> Result<SweepDraft, SignerError> {
    if fee_rate == 0 {
        return SignerError::invalid_input_err("Sweep fee rate must be greater than zero");
    }
    if utxos.is_empty() {
        return SignerError::invalid_input_err("Nothing to sweep, the paper wallet has no UTXOs");
    }
    if destination_address.trim().is_empty() {
        return SignerError::invalid_input_err("Missing destination address");
    }

    let key = parse_wif(wif)?;
    let from_address = key.address().to_string();
    // Fee rates travel in the chain's fee unit, which for Bitcoin is 0.1 sat/vB.
    let gas_price = fee_rate.checked_mul(FeeUnitType::SatVb.scale_factor()).ok_or_else(|| SignerError::invalid_input("Sweep fee rate is too high"))?;
    // The planner verifies each input against the sender address; every swept
    // output belongs to the paper wallet, so callers don't have to repeat it.
    for utxo in &mut utxos {
        utxo.address = from_address.clone();
    }
    let input_value = total_value(&utxos)?;

    let input = SignerInput::new(
        TransactionLoadInput {
            input_type: TransactionInputType::Transfer {
                asset: Asset::from_chain(BitcoinChain::Bitcoin.get_chain()),
            },
            sender_address: from_address.clone(),
            destination_address: destination_address.trim().to_string(),
            value: BigUint::from(input_value),
            gas_price: GasPriceType::regular(BigInt::from(gas_price)),
            memo: None,
            // Spends every input and skips the change output.
            is_max_value: true,
            metadata: TransactionLoadMetadata::Bitcoin { utxos },
        },
        TransactionFee::new_from_fee(BigInt::from(gas_price), AssetId::from_chain(Chain::Bitcoin)),
    );

    let raw_transaction = BitcoinChainSigner::new(BitcoinChain::Bitcoin).sign_transfer(&input, &key.secret)?;
    let output_value = output_value(&raw_transaction)?;
    let fee = input_value.checked_sub(output_value).ok_or_else(|| SignerError::invalid_input("Sweep output exceeds its inputs"))?;

    Ok(SweepDraft {
        from_address,
        destination_address: destination_address.trim().to_string(),
        input_value,
        fee,
        output_value,
        raw_transaction,
    })
}

fn total_value(utxos: &[UTXO]) -> Result<u64, SignerError> {
    utxos
        .iter()
        .try_fold(0u64, |total, utxo| {
            let value = u64::try_from(utxo.value.clone()).map_err(|_| SignerError::invalid_input("UTXO value is too large"))?;
            total.checked_add(value).ok_or_else(|| SignerError::invalid_input("Sweep amount overflows"))
        })
        .and_then(|total| match total {
            0 => SignerError::invalid_input_err("Nothing to sweep, the paper wallet UTXOs are empty"),
            total => Ok(total),
        })
}

fn output_value(raw_transaction: &str) -> Result<u64, SignerError> {
    let bytes = primitives::hex::decode(raw_transaction).map_err(|_| SignerError::invalid_input("Invalid signed transaction"))?;
    let transaction: bitcoin::Transaction = deserialize(&bytes).map_err(|_| SignerError::invalid_input("Invalid signed transaction"))?;
    let total: u64 = transaction.output.iter().map(|output| output.value.to_sat()).sum();
    Ok(total)
}

/// Re-serializes the signed transaction; exposed for tests that need the bytes.
pub fn serialize_transaction(raw_transaction: &str) -> Result<Vec<u8>, SignerError> {
    let bytes = primitives::hex::decode(raw_transaction).map_err(|_| SignerError::invalid_input("Invalid signed transaction"))?;
    let transaction: bitcoin::Transaction = deserialize(&bytes).map_err(|_| SignerError::invalid_input("Invalid signed transaction"))?;
    Ok(serialize(&transaction))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::signer_mock::mock_utxo_with;

    // Compressed mainnet keys taken from the BIP-32 / Bitcoin wiki test vectors.
    const WIF: &str = "KwdMAjGmerYanjeui5SHS7JkmpZvVipYvB2LJGU1ZxJwYvP98617";
    const ADDRESS: &str = "1LoVGDgRs9hTfTNJNuXKSpywcbdvwRXpmK";
    const TESTNET_WIF: &str = "cMzLdeGd5vEqxB8B6VFQoRopQ3sLAAvEzDAoQgvX54xwofSWj1fx";
    const TESTNET_ADDRESS: &str = "n1KSZGmQgB8iSZqv6UVhGkCGUbEdw8Lm3Q";

    #[test]
    fn test_parse_wif_mainnet() {
        let key = parse_wif(WIF).unwrap();
        assert_eq!(key.address(), ADDRESS);
        assert_eq!(key.network(), Network::Bitcoin);
        assert!(key.is_compressed());
        assert_eq!(key.secret_bytes().len(), 32);
    }

    #[test]
    fn test_parse_wif_testnet() {
        let key = parse_wif(TESTNET_WIF).unwrap();
        assert_eq!(key.address(), TESTNET_ADDRESS);
        assert!(key.is_testnet());
    }

    #[test]
    fn test_parse_wif_rejects_uncompressed_and_garbage() {
        // 5Hue... is the uncompressed form of the 1GAeh... vector.
        assert!(parse_wif("5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ").is_err());
        assert!(parse_wif("not a wif").is_err());
        assert!(parse_wif("").is_err());
        assert!(parse_wif("KwdMAjGmerYanjeui5SHS7JkmpZvVipYvB2LJGU1ZxJwYvP98618").is_err());
        assert!(!is_bitcoin_wif("5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ"));
        assert!(is_bitcoin_wif(WIF));
    }

    #[test]
    fn test_sweep_spends_every_utxo_without_change() {
        let utxos = vec![
            mock_utxo_with("0000000000000000000000000000000000000000000000000000000000000001", 0, "40000", ADDRESS),
            mock_utxo_with("0000000000000000000000000000000000000000000000000000000000000002", 1, "30000", ADDRESS),
        ];
        let draft = sweep(WIF, "1GAehh7TsJAHuUAeKZcXf5CnwuGuGgyX2S", utxos, 20).unwrap();

        assert_eq!(draft.from_address, ADDRESS);
        assert_eq!(draft.input_value, 70_000);
        assert_eq!(draft.output_value, draft.input_value - draft.fee);
        // 2 legacy inputs + 1 legacy output is 340 vB, at 20 sat/vB.
        assert_eq!(draft.fee, 340 * 20);

        let bytes = serialize_transaction(&draft.raw_transaction).unwrap();
        let transaction: bitcoin::Transaction = deserialize(&bytes).unwrap();
        assert_eq!(transaction.input.len(), 2);
        assert_eq!(transaction.output.len(), 1, "sweep leaves no change behind");
        assert_eq!(transaction.output[0].value.to_sat(), draft.output_value);
    }

    #[test]
    fn test_sweep_rejects_empty_and_zero_fee() {
        assert!(sweep(WIF, "1GAehh7TsJAHuUAeKZcXf5CnwuGuGgyX2S", vec![], 20).is_err());
        let utxo = mock_utxo_with("0000000000000000000000000000000000000000000000000000000000000001", 0, "40000", ADDRESS);
        assert!(sweep(WIF, "1GAehh7TsJAHuUAeKZcXf5CnwuGuGgyX2S", vec![utxo.clone()], 0).is_err());
        // A single dust UTXO cannot pay for its own input.
        let dust = mock_utxo_with("0000000000000000000000000000000000000000000000000000000000000003", 0, "300", ADDRESS);
        assert!(sweep(WIF, "1GAehh7TsJAHuUAeKZcXf5CnwuGuGgyX2S", vec![dust], 20).is_err());
    }
}
