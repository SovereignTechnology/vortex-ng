//! What became of a transaction that may be out, read from the blocks themselves: it is in one, or another transaction
//! that spends one of its inputs is.

use std::collections::HashSet;

use vortex_ng_chain::{ChainError, CoreRpc};
use vortex_ng_core::bitcoin::{Block, BlockHash, OutPoint, Transaction, Txid};

/// The blocks of the best chain.
pub(crate) trait Blocks {
    fn tip(&self) -> Result<u32, ChainError>;
    fn hash(&self, height: u32) -> Result<BlockHash, ChainError>;
    fn block(&self, hash: &BlockHash) -> Result<Block, ChainError>;
}

impl Blocks for CoreRpc {
    fn tip(&self) -> Result<u32, ChainError> {
        self.tip_height()
    }
    fn hash(&self, height: u32) -> Result<BlockHash, ChainError> {
        self.block_hash(height)
    }
    fn block(&self, hash: &BlockHash) -> Result<Block, ChainError> {
        CoreRpc::block(self, hash)
    }
}

/// What the chain says about the transaction now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fate {
    /// Neither it nor a conflict is in a block.
    Open,
    /// It is in a block, with this many confirmations.
    Confirmed { confirmations: u32 },
    /// `by` spends one of its inputs, in a block with this many confirmations.
    Conflict { by: Txid, confirmations: u32 },
}

#[derive(Clone, Copy)]
enum Found {
    Itself,
    Conflict(Txid),
}

/// The blocks read so far for one transaction. Kept between looks, so that each reads only what is new; a block that
/// left the chain takes what it held with it, and the count starts again from where the transaction turns up next.
pub(crate) struct Scan {
    txid: Txid,
    spends: HashSet<OutPoint>,
    from: u32,
    read: Vec<BlockHash>,
    found: Option<(u32, Found)>,
}

/// Times one look starts again because the chain changed under it.
const TRIES: usize = 5;

impl Scan {
    /// For `tx`, which no block below `from` can hold, nor a conflict with it.
    pub(crate) fn new(tx: &Transaction, from: u32) -> Scan {
        Scan {
            txid: tx.compute_txid(),
            spends: tx.input.iter().map(|input| input.previous_output).collect(),
            from,
            read: Vec::new(),
            found: None,
        }
    }

    /// The height of the next block to read.
    fn next(&self) -> u32 {
        self.from
            .saturating_add(u32::try_from(self.read.len()).unwrap_or(u32::MAX))
    }

    /// Read what is new in the chain.
    pub(crate) fn look(&mut self, chain: &impl Blocks) -> Result<Fate, ChainError> {
        for _ in 0..TRIES {
            // The blocks read that are no longer in the chain.
            while !self.stands(chain)? {
                self.read.pop();
                let height = self.next();
                if self.found.is_some_and(|(at, _)| at >= height) {
                    self.found = None;
                }
            }
            let tip = chain.tip()?;
            // The node also gives a block that has left the chain since its hash was asked for.
            if self.read_to(tip, chain)? && self.stands(chain)? {
                let deep = |at: u32| tip.saturating_sub(at).saturating_add(1);
                return Ok(match self.found {
                    None => Fate::Open,
                    Some((at, Found::Itself)) => Fate::Confirmed {
                        confirmations: deep(at),
                    },
                    Some((at, Found::Conflict(by))) => Fate::Conflict {
                        by,
                        confirmations: deep(at),
                    },
                });
            }
        }
        // The next look goes on from here.
        Ok(Fate::Open)
    }

    /// Whether the last block read is in the chain, and so all of them.
    fn stands(&self, chain: &impl Blocks) -> Result<bool, ChainError> {
        let Some(last) = self.read.last() else {
            return Ok(true);
        };
        let height = self.next() - 1;
        Ok(height <= chain.tip()? && chain.hash(height)? == *last)
    }

    /// Read the blocks up to `tip`; `false` when one does not follow the one before it: the chain has changed.
    fn read_to(&mut self, tip: u32, chain: &impl Blocks) -> Result<bool, ChainError> {
        while self.next() <= tip {
            let height = self.next();
            let hash = chain.hash(height)?;
            let block = chain.block(&hash)?;
            if self
                .read
                .last()
                .is_some_and(|last| block.header.prev_blockhash != *last)
            {
                return Ok(false);
            }
            if self.found.is_none() {
                self.found = block
                    .txdata
                    .iter()
                    .find_map(|tx| self.what(tx))
                    .map(|found| (height, found));
            }
            self.read.push(hash);
        }
        Ok(true)
    }

    fn what(&self, tx: &Transaction) -> Option<Found> {
        // Every transaction that spends one of its inputs is a conflict, but itself.
        if !tx
            .input
            .iter()
            .any(|input| self.spends.contains(&input.previous_output))
        {
            return None;
        }
        let txid = tx.compute_txid();
        Some(if txid == self.txid {
            Found::Itself
        } else {
            Found::Conflict(txid)
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::cell::{Cell, RefCell};

    use vortex_ng_core::bitcoin::blockdata::constants::genesis_block;
    use vortex_ng_core::bitcoin::hashes::Hash;
    use vortex_ng_core::bitcoin::{
        Amount, Network, ScriptBuf, Sequence, TxIn, TxOut, Witness, absolute, transaction,
    };

    use super::*;

    /// A transaction spending the outputs `inputs` name, told apart by what it pays.
    pub(crate) fn tx(inputs: &[u8], sat: u64) -> Transaction {
        Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: inputs
                .iter()
                .map(|byte| TxIn {
                    previous_output: OutPoint {
                        txid: Txid::from_byte_array([*byte; 32]),
                        vout: 0,
                    },
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::MAX,
                    witness: Witness::new(),
                })
                .collect(),
            output: vec![TxOut {
                value: Amount::from_sat(sat),
                script_pubkey: ScriptBuf::new(),
            }],
        }
    }

    /// A chain made of blocks that follow each other.
    pub(crate) struct Chain {
        pub(crate) blocks: RefCell<Vec<Block>>,
        /// Those that left it. A node still gives them to whoever names one.
        gone: RefCell<Vec<Block>>,
        made: Cell<u32>,
        pub(crate) asked: Cell<usize>,
    }

    impl Chain {
        pub(crate) fn new() -> Chain {
            Chain {
                blocks: RefCell::new(vec![genesis_block(Network::Regtest)]),
                gone: RefCell::new(Vec::new()),
                made: Cell::new(0),
                asked: Cell::new(0),
            }
        }
        pub(crate) fn mine(&self, txdata: Vec<Transaction>) {
            let mut blocks = self.blocks.borrow_mut();
            let last = blocks.last().unwrap();
            self.made.set(self.made.get() + 1);
            let mut header = last.header;
            header.prev_blockhash = last.block_hash();
            header.nonce = self.made.get();
            blocks.push(Block { header, txdata });
        }
        /// Take the last `count` blocks out of the chain.
        pub(crate) fn reorg(&self, count: usize) {
            let mut blocks = self.blocks.borrow_mut();
            let left = blocks.len() - count;
            self.gone.borrow_mut().extend(blocks.drain(left..));
        }
    }

    impl Blocks for Chain {
        fn tip(&self) -> Result<u32, ChainError> {
            Ok(self.blocks.borrow().len() as u32 - 1)
        }
        fn hash(&self, height: u32) -> Result<BlockHash, ChainError> {
            let blocks = self.blocks.borrow();
            let block = blocks.get(height as usize);
            block.map(Block::block_hash).ok_or(ChainError::Rpc {
                code: -8,
                message: "Block height out of range".into(),
            })
        }
        fn block(&self, hash: &BlockHash) -> Result<Block, ChainError> {
            self.asked.set(self.asked.get() + 1);
            let (blocks, gone) = (self.blocks.borrow(), self.gone.borrow());
            let block = blocks
                .iter()
                .chain(gone.iter())
                .find(|b| b.block_hash() == *hash);
            block.cloned().ok_or(ChainError::Rpc {
                code: -5,
                message: "Block not found".into(),
            })
        }
    }

    fn confirmed(confirmations: u32) -> Fate {
        Fate::Confirmed { confirmations }
    }

    #[test]
    fn a_transaction_is_found_where_it_confirms_and_lost_with_its_block() {
        let chain = Chain::new();
        chain.mine(vec![tx(&[9], 1)]);
        let ours = tx(&[1, 2], 1_000);
        let mut scan = Scan::new(&ours, 1);
        assert_eq!(scan.look(&chain).unwrap(), Fate::Open);
        chain.mine(vec![tx(&[8], 1), ours.clone()]);
        assert_eq!(scan.look(&chain).unwrap(), confirmed(1));
        chain.reorg(1);
        assert_eq!(scan.look(&chain).unwrap(), Fate::Open);
        // Two blocks in its block's place, without it, then one with it.
        chain.mine(vec![]);
        chain.mine(vec![]);
        assert_eq!(scan.look(&chain).unwrap(), Fate::Open);
        chain.mine(vec![ours]);
        assert_eq!(scan.look(&chain).unwrap(), confirmed(1));
        // Only what is new is read.
        let asked = chain.asked.get();
        assert_eq!(scan.look(&chain).unwrap(), confirmed(1));
        assert_eq!(chain.asked.get(), asked);
        // It gets deeper with every block.
        chain.mine(vec![]);
        chain.mine(vec![]);
        assert_eq!(scan.look(&chain).unwrap(), confirmed(3));
    }

    type Change<'a> = &'a dyn Fn(&Chain);

    /// A chain that changes once, right after it was first asked for the block at a height.
    struct Changing<'a> {
        chain: &'a Chain,
        at: u32,
        change: Cell<Option<Change<'a>>>,
    }

    impl Blocks for Changing<'_> {
        fn tip(&self) -> Result<u32, ChainError> {
            self.chain.tip()
        }
        fn hash(&self, height: u32) -> Result<BlockHash, ChainError> {
            let hash = self.chain.hash(height);
            if height == self.at
                && let Some(change) = self.change.take()
            {
                change(self.chain);
            }
            hash
        }
        fn block(&self, hash: &BlockHash) -> Result<Block, ChainError> {
            self.chain.block(hash)
        }
    }

    #[test]
    fn a_block_that_comes_in_while_the_chain_is_read_is_not_missed() {
        let chain = Chain::new();
        chain.mine(vec![]);
        chain.mine(vec![]);
        let ours = tx(&[1, 2], 1_000);
        let mut scan = Scan::new(&ours, 0);
        assert_eq!(scan.look(&chain).unwrap(), Fate::Open);
        chain.mine(vec![]);
        // Asked for the last block it has read, the chain still has it. The next one follows another: that one holds
        // the transaction.
        let change = |chain: &Chain| {
            chain.reorg(2);
            chain.mine(vec![ours.clone()]);
            chain.mine(vec![]);
        };
        let changing = Changing {
            chain: &chain,
            at: 2,
            change: Cell::new(Some(&change)),
        };
        let confirmed = Fate::Confirmed { confirmations: 2 };
        assert_eq!(scan.look(&changing).unwrap(), confirmed);
        assert!(changing.change.take().is_none());
    }

    #[test]
    fn a_block_that_leaves_the_chain_while_it_is_read_does_not_count() {
        let chain = Chain::new();
        chain.mine(vec![tx(&[7, 2], 5)]);
        // Its hash was asked for, and another block has its place when it is read.
        let change = |chain: &Chain| {
            chain.reorg(1);
            chain.mine(vec![]);
        };
        let changing = Changing {
            chain: &chain,
            at: 1,
            change: Cell::new(Some(&change)),
        };
        let mut scan = Scan::new(&tx(&[1, 2], 1_000), 1);
        assert_eq!(scan.look(&changing).unwrap(), Fate::Open);
        assert!(changing.change.take().is_none());
    }

    #[test]
    fn a_conflict_is_counted_from_its_own_block_and_again_after_a_reorg() {
        let chain = Chain::new();
        let ours = tx(&[1, 2], 1_000);
        let conflict = tx(&[7, 2], 5);
        let fate = |confirmations| Fate::Conflict {
            by: conflict.compute_txid(),
            confirmations,
        };
        chain.mine(vec![conflict.clone()]);
        let mut scan = Scan::new(&ours, 0);
        assert_eq!(scan.look(&chain).unwrap(), fate(1));
        chain.mine(vec![]);
        assert_eq!(scan.look(&chain).unwrap(), fate(2));
        // Both blocks go. The conflict comes back one block later: it is one deep again.
        chain.reorg(2);
        chain.mine(vec![]);
        chain.mine(vec![conflict.clone()]);
        assert_eq!(scan.look(&chain).unwrap(), fate(1));
        // Or ours does, instead of it.
        chain.reorg(1);
        chain.mine(vec![ours.clone()]);
        assert_eq!(scan.look(&chain).unwrap(), confirmed(1));
        // A look that starts late, after a restart, sees the same.
        assert_eq!(Scan::new(&ours, 0).look(&chain).unwrap(), confirmed(1));
    }
}
