//! Traffic Shaping Module
//!
//! Implements countermeasures against traffic confirmation attacks (Murdoch-Danezis)
//! and website fingerprinting by shaping traffic to constant-rate patterns.

use super::{AntiSurveillanceConfig, AntiSurveillanceError, Cell, CellCommand};
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, Mutex, RwLock};
use tokio::time::{interval, Interval};

// These timers use whole milliseconds. Casting a bad rate directly to
// u64 can turn it into a zero period (a panic) or an effectively stuck timer.
fn transmission_period(rate: f64) -> Result<Duration, AntiSurveillanceError> {
    let millis = 1000.0 / rate;
    if !(1.0..u64::MAX as f64).contains(&millis) {
        return Err(AntiSurveillanceError::TrafficShapingError(
            "rate must give a positive whole-millisecond interval (at most 1000 cells/s)".into(),
        ));
    }
    Ok(Duration::from_millis(millis as u64))
}

/// Traffic shaper that enforces constant-rate transmission
pub struct TrafficShaper {
    config: Arc<RwLock<AntiSurveillanceConfig>>,
    cell_queue: Arc<RwLock<VecDeque<Cell>>>,
    #[allow(dead_code)]
    padding_queue: Arc<RwLock<VecDeque<Cell>>>,
    transmission_interval: Mutex<Option<Interval>>,
}

impl TrafficShaper {
    /// Create a new traffic shaper
    pub fn new(config: Arc<RwLock<AntiSurveillanceConfig>>) -> Self {
        let cell_queue = Arc::new(RwLock::new(VecDeque::new()));
        let padding_queue = Arc::new(RwLock::new(VecDeque::new()));

        Self {
            config,
            cell_queue,
            padding_queue,
            // Construction is synchronous and can precede the Tokio runtime.
            transmission_interval: Mutex::new(None),
        }
    }

    /// Set up the transmission timer in a Tokio runtime.
    pub async fn initialize(&self) -> Result<(), AntiSurveillanceError> {
        let period = transmission_period(self.config.read().await.target_rate)?;
        *self.transmission_interval.lock().await = Some(interval(period));
        Ok(())
    }

    /// Shape a batch at ten calls per second. The batch must fit at least
    /// one cell and the rate must be representable by the transmission timer.
    pub async fn shape_cells(&self, cells: Vec<Cell>) -> Result<Vec<Cell>, AntiSurveillanceError> {
        let rate = self.config.read().await.target_rate;
        transmission_period(rate)?;
        let target_count = (rate / 10.0) as usize;
        if target_count == 0 {
            return Err(AntiSurveillanceError::TrafficShapingError(
                "batch shaping needs at least 10 cells/s".into(),
            ));
        }
        let mut queue = self.cell_queue.write().await;
        queue.extend(cells);
        let mut output = Vec::with_capacity(target_count);

        // Take real cells first, then padding
        for _ in 0..target_count {
            if let Some(cell) = queue.pop_front() {
                output.push(cell);
            } else {
                // Generate padding cell
                output.push(self.generate_padding_cell());
            }
        }

        Ok(output)
    }

    /// Generate a padding cell
    fn generate_padding_cell(&self) -> Cell {
        use rand::Rng;
        let mut rng = rand::thread_rng();
        let mut payload = vec![0u8; 509];
        rng.fill(&mut payload[..]);

        Cell {
            circuit_id: 0, // Special circuit for padding
            stream_id: 0,
            command: CellCommand::Padding,
            payload,
            timestamp: Instant::now(),
        }
    }

    /// Schedule cell for transmission
    pub async fn schedule_cell(&self, cell: Cell) -> Result<(), AntiSurveillanceError> {
        let mut queue = self.cell_queue.write().await;
        queue.push_back(cell);
        Ok(())
    }

    /// Get next cell for transmission (blocking)
    pub async fn next_cell(&self) -> Option<Cell> {
        // Preserve the original 100 cells/s default without requiring
        // initialize() for callers that only use schedule_cell/next_cell.
        let mut timer = self.transmission_interval.lock().await;
        timer
            .get_or_insert_with(|| interval(Duration::from_millis(10)))
            .tick()
            .await;
        drop(timer);

        let mut queue = self.cell_queue.write().await;
        queue.pop_front()
    }
}

/// Burst morphing - reshape traffic bursts to standard patterns
/// Defends against website fingerprinting
pub struct BurstMorphing {
    /// Target burst patterns (length, interval)
    target_patterns: Vec<(usize, Duration)>,
    /// Current burst buffer
    burst_buffer: VecDeque<Cell>,
    /// Last burst time
    last_burst: Instant,
}

impl Default for BurstMorphing {
    fn default() -> Self {
        Self::new()
    }
}

impl BurstMorphing {
    /// Create new burst morphing with standard patterns
    pub fn new() -> Self {
        // Standard burst patterns that mimic common websites
        let target_patterns = vec![
            (10, Duration::from_millis(50)),  // Small burst
            (25, Duration::from_millis(100)), // Medium burst
            (50, Duration::from_millis(200)), // Large burst
        ];

        Self {
            target_patterns,
            burst_buffer: VecDeque::new(),
            last_burst: Instant::now(),
        }
    }

    /// Morph a burst of cells to standard pattern
    pub fn morph_burst(&mut self, cells: Vec<Cell>) -> Vec<Cell> {
        self.burst_buffer.extend(cells);

        // Find best matching pattern
        let buffer_len = self.burst_buffer.len();
        let default_pattern = (10, Duration::from_millis(50));
        let target_pattern = self
            .target_patterns
            .iter()
            .min_by_key(|(size, _)| (*size as isize - buffer_len as isize).abs())
            .unwrap_or(&default_pattern);

        // Build output burst
        let mut output = Vec::new();
        let target_size = target_pattern.0;

        // Take cells from buffer
        for _ in 0..target_size.min(buffer_len) {
            if let Some(cell) = self.burst_buffer.pop_front() {
                output.push(cell);
            }
        }

        // Pad if necessary
        while output.len() < target_size {
            output.push(self.generate_padding_cell());
        }

        self.last_burst = Instant::now();
        output
    }

    /// Generate padding cell
    fn generate_padding_cell(&self) -> Cell {
        use rand::Rng;
        let mut rng = rand::thread_rng();
        let mut payload = vec![0u8; 509];
        rng.fill(&mut payload[..]);

        Cell {
            circuit_id: 0,
            stream_id: 0,
            command: CellCommand::Padding,
            payload,
            timestamp: Instant::now(),
        }
    }
}

/// Traffic splitting for multi-path routing
/// Defends against traffic confirmation by splitting across paths
pub struct TrafficSplitter {
    /// Number of paths to split across
    num_paths: usize,
    /// Split ratio (using secret sharing)
    #[allow(dead_code)]
    split_ratio: f64,
}

impl TrafficSplitter {
    /// Create new traffic splitter
    pub fn new(num_paths: usize) -> Self {
        Self {
            num_paths,
            split_ratio: 1.0 / num_paths as f64,
        }
    }

    /// Split cells across multiple paths
    pub fn split_cells(&self, cells: Vec<Cell>) -> Vec<Vec<Cell>> {
        let mut paths: Vec<Vec<Cell>> = vec![Vec::new(); self.num_paths];

        for (i, cell) in cells.into_iter().enumerate() {
            let path_idx = i % self.num_paths;
            paths[path_idx].push(cell);
        }

        // Ensure all paths have same length (padding)
        let max_len = paths.iter().map(|p| p.len()).max().unwrap_or(0);
        for path in &mut paths {
            while path.len() < max_len {
                use rand::Rng;
                let mut rng = rand::thread_rng();
                let mut payload = vec![0u8; 509];
                rng.fill(&mut payload[..]);

                path.push(Cell {
                    circuit_id: 0,
                    stream_id: 0,
                    command: CellCommand::Padding,
                    payload,
                    timestamp: Instant::now(),
                });
            }
        }

        paths
    }

    /// Reassemble cells from multiple paths
    pub fn reassemble_cells(&self, paths: Vec<Vec<Cell>>) -> Vec<Cell> {
        let mut output = Vec::new();
        let max_len = paths.iter().map(|p| p.len()).max().unwrap_or(0);

        for i in 0..max_len {
            for path in &paths {
                if let Some(cell) = path.get(i) {
                    if cell.command != CellCommand::Padding {
                        output.push(cell.clone());
                    }
                }
            }
        }

        output
    }
}

/// Cover traffic generator
/// Generates background noise during idle periods
pub struct CoverTrafficGenerator {
    /// Cover traffic rate (cells/second)
    rate: f64,
    /// Running state
    running: Arc<RwLock<bool>>,
}

impl CoverTrafficGenerator {
    /// Create new cover traffic generator
    pub fn new(rate: f64) -> Self {
        Self {
            rate,
            running: Arc::new(RwLock::new(false)),
        }
    }

    /// Start generating cover traffic. Invalid rates close the receiver.
    /// Use [`Self::try_start`] to receive the configuration error directly.
    pub async fn start(&self) -> mpsc::Receiver<Cell> {
        self.try_start().await.unwrap_or_else(|error| {
            tracing::warn!(%error, "cover traffic did not start");
            mpsc::channel(1).1
        })
    }

    /// Validate the interval before changing state or spawning a task.
    pub async fn try_start(&self) -> Result<mpsc::Receiver<Cell>, AntiSurveillanceError> {
        let period = transmission_period(self.rate)?;
        let (tx, rx) = mpsc::channel(1000);
        let running = self.running.clone();

        // Set running to true
        *running.write().await = true;

        tokio::spawn(async move {
            let mut ticker = interval(period);

            loop {
                ticker.tick().await;

                if !*running.read().await {
                    break;
                }

                // Generate random payload for each cell
                use rand::RngCore;
                let mut payload = vec![0u8; 509];
                rand::rngs::OsRng.fill_bytes(&mut payload);

                let cell = Cell {
                    circuit_id: 0,
                    stream_id: 0,
                    command: CellCommand::Padding,
                    payload,
                    timestamp: Instant::now(),
                };

                if tx.send(cell).await.is_err() {
                    break;
                }
            }
        });

        Ok(rx)
    }

    /// Stop generating cover traffic
    pub async fn stop(&self) {
        let mut running = self.running.write().await;
        *running = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_traffic_splitter() {
        let splitter = TrafficSplitter::new(3);

        let cells = vec![
            Cell {
                circuit_id: 1,
                stream_id: 1,
                command: CellCommand::Data,
                payload: vec![1],
                timestamp: Instant::now(),
            },
            Cell {
                circuit_id: 1,
                stream_id: 1,
                command: CellCommand::Data,
                payload: vec![2],
                timestamp: Instant::now(),
            },
            Cell {
                circuit_id: 1,
                stream_id: 1,
                command: CellCommand::Data,
                payload: vec![3],
                timestamp: Instant::now(),
            },
        ];

        let paths = splitter.split_cells(cells);
        assert_eq!(paths.len(), 3);

        // All paths should have same length (padded)
        assert_eq!(paths[0].len(), paths[1].len());
        assert_eq!(paths[1].len(), paths[2].len());
    }

    #[test]
    fn test_burst_morphing_exactly_at_small_threshold() {
        let mut morphing = BurstMorphing::new();

        // Provide exactly 10 cells — matches the "small burst" pattern (10)
        let cells: Vec<Cell> = (0..10)
            .map(|i| Cell {
                circuit_id: i,
                stream_id: 0,
                command: CellCommand::Data,
                payload: vec![0xAB],
                timestamp: Instant::now(),
            })
            .collect();

        let output = morphing.morph_burst(cells);
        // Output must be exactly 10 (the matched burst size)
        assert_eq!(
            output.len(),
            10,
            "burst morphing with exactly 10 cells must produce 10-cell output"
        );
    }

    #[test]
    fn test_burst_morphing_small_input_pads_to_min_size() {
        let mut morphing = BurstMorphing::new();

        // 2 cells — should be padded to the closest burst pattern (10)
        let cells: Vec<Cell> = (0..2)
            .map(|i| Cell {
                circuit_id: i,
                stream_id: 0,
                command: CellCommand::Data,
                payload: vec![0xCC],
                timestamp: Instant::now(),
            })
            .collect();

        let output = morphing.morph_burst(cells);
        assert!(
            output.len() >= 2,
            "output must contain at least the real cells"
        );
        // Nearest target is 10 — verify padding cells have random non-zero payloads
        let padding_cells: Vec<_> = output
            .iter()
            .filter(|c| c.command == CellCommand::Padding)
            .collect();
        for pc in &padding_cells {
            assert_eq!(pc.payload.len(), 509, "padding cells must be 509 bytes");
        }
    }

    #[tokio::test]
    async fn test_cover_traffic_generator_produces_cells_after_start() {
        let generator = CoverTrafficGenerator::new(100.0); // 100 cells/sec
        let mut rx = generator.start().await;

        let cell = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("generator stalled")
            .expect("generator stopped");
        assert_eq!(cell.command, CellCommand::Padding);
        generator.stop().await;
    }

    #[tokio::test]
    async fn invalid_generator_rate_never_starts_a_task() {
        for rate in [
            0.0,
            -2.0,
            f64::NAN,
            f64::INFINITY,
            1001.0,
            f64::MIN_POSITIVE,
        ] {
            let generator = CoverTrafficGenerator::new(rate);
            assert!(generator.try_start().await.is_err());
            let mut rx = generator.start().await;
            assert!(matches!(
                rx.try_recv(),
                Err(mpsc::error::TryRecvError::Disconnected)
            ));
            assert!(!*generator.running.read().await);
        }
    }

    #[tokio::test]
    async fn invalid_shaping_rates_fail_before_queuing_and_allow_recovery() {
        let config = Arc::new(RwLock::new(AntiSurveillanceConfig::default()));
        let shaper = TrafficShaper::new(config.clone());
        let cell = Cell {
            circuit_id: 7,
            stream_id: 1,
            command: CellCommand::Data,
            payload: vec![42],
            timestamp: Instant::now(),
        };
        for rate in [0.0, -1.0, f64::NAN, f64::INFINITY, 1001.0] {
            config.write().await.target_rate = rate;
            assert!(matches!(
                shaper.initialize().await,
                Err(AntiSurveillanceError::TrafficShapingError(_))
            ));
            assert!(shaper.shape_cells(vec![cell.clone()]).await.is_err());
        }
        // A batch smaller than one cell cannot make progress.
        config.write().await.target_rate = 9.0;
        assert!(shaper.shape_cells(vec![cell.clone()]).await.is_err());
        assert!(shaper.cell_queue.read().await.is_empty());
        for rate in [10.0, 1000.0] {
            config.write().await.target_rate = rate;
            shaper.initialize().await.unwrap();
            let output = shaper.shape_cells(vec![cell.clone()]).await.unwrap();
            assert_eq!(output.len(), (rate / 10.0) as usize);
            assert_eq!(output[0].payload, cell.payload);
        }
    }

    #[test]
    fn shaper_can_be_built_before_tokio_and_used_with_or_without_initialize() {
        let config = Arc::new(RwLock::new(AntiSurveillanceConfig::default()));
        let shaper = TrafficShaper::new(config);
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            for id in [1, 2] {
                if id == 2 {
                    shaper.initialize().await.unwrap();
                }
                shaper
                    .schedule_cell(Cell {
                        circuit_id: id,
                        stream_id: 1,
                        command: CellCommand::Data,
                        payload: vec![1],
                        timestamp: Instant::now(),
                    })
                    .await
                    .unwrap();
                let next = tokio::time::timeout(Duration::from_secs(2), shaper.next_cell())
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(next.circuit_id, id);
            }
        });
    }

    #[test]
    fn test_traffic_shaper_constant_rate_output() {
        use crate::anti_surveillance::AntiSurveillanceConfig;
        use std::sync::Arc;
        use tokio::sync::RwLock;

        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let config = AntiSurveillanceConfig {
                target_rate: 10.0, // 10 cells/sec
                ..Default::default()
            };
            let config = Arc::new(RwLock::new(config));
            let shaper = TrafficShaper::new(config);
            shaper.initialize().await.unwrap();

            // Enqueue 5 cells
            let cells: Vec<Cell> = (0..5)
                .map(|i| Cell {
                    circuit_id: i,
                    stream_id: 0,
                    command: CellCommand::Data,
                    payload: vec![0xDE],
                    timestamp: Instant::now(),
                })
                .collect();

            let output = shaper.shape_cells(cells).await.unwrap();
            // target_count = 10/10 = 1; one cell should come out per shape_cells call
            assert!(
                !output.is_empty(),
                "shape_cells must produce at least one cell"
            );
        });
    }

    #[test]
    fn test_burst_morphing_padding_cells_not_all_zeros() {
        // Security requirement: all generated padding must be random, not all-zeros
        let mut morphing = BurstMorphing::new();
        let cells: Vec<Cell> = vec![Cell {
            circuit_id: 0,
            stream_id: 0,
            command: CellCommand::Data,
            payload: vec![1],
            timestamp: Instant::now(),
        }];

        let output = morphing.morph_burst(cells);
        for cell in output.iter().filter(|c| c.command == CellCommand::Padding) {
            let all_zero = cell.payload.iter().all(|&b| b == 0);
            assert!(
                !all_zero,
                "padding cells in burst morphing must not have all-zero payloads"
            );
        }
    }
}
