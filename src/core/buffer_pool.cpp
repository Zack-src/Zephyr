#include "zephyr/core/buffer_pool.hpp"

#include <bit>
#include <utility>

namespace zephyr {

PooledBuffer::PooledBuffer(PooledBuffer&& other) noexcept
    : memory_(std::move(other.memory_)),
      capacity_(std::exchange(other.capacity_, 0)),
      pool_(std::exchange(other.pool_, nullptr)) {}

PooledBuffer& PooledBuffer::operator=(PooledBuffer&& other) noexcept {
    if (this != &other) {
        release();
        memory_ = std::move(other.memory_);
        capacity_ = std::exchange(other.capacity_, 0);
        pool_ = std::exchange(other.pool_, nullptr);
    }
    return *this;
}

void PooledBuffer::release() noexcept {
    if (memory_ && pool_) pool_->recycle(std::move(memory_), capacity_);
    memory_.reset();
    capacity_ = 0;
    pool_ = nullptr;
}

BufferPool::BufferPool(std::size_t block_size, std::size_t preallocate, std::size_t max_cached)
    : block_size_(block_size), max_cached_(max_cached) {
    free_.reserve(max_cached_);
    for (std::size_t i = 0; i < preallocate && i < max_cached_; ++i) {
        free_.emplace_back(new Byte[block_size_]);
    }
}

PooledBuffer BufferPool::acquire(std::size_t min_capacity) {
    PooledBuffer buffer;
    if (min_capacity > block_size_) {
        if (min_capacity > kMaxLargeClass) {
            buffer.memory_.reset(new Byte[min_capacity]);
            buffer.capacity_ = min_capacity;
            return buffer;
        }
        const std::size_t size_class = std::bit_ceil(min_capacity);
        {
            std::lock_guard lock(mutex_);
            auto& bucket = large_[size_class];
            if (!bucket.empty()) {
                buffer.memory_ = std::move(bucket.back());
                bucket.pop_back();
            }
        }
        if (!buffer.memory_) buffer.memory_.reset(new Byte[size_class]);
        buffer.capacity_ = size_class;
        buffer.pool_ = this;
        return buffer;
    }
    {
        std::lock_guard lock(mutex_);
        if (!free_.empty()) {
            buffer.memory_ = std::move(free_.back());
            free_.pop_back();
        }
    }
    if (!buffer.memory_) buffer.memory_.reset(new Byte[block_size_]);
    buffer.capacity_ = block_size_;
    buffer.pool_ = this;
    return buffer;
}

std::size_t BufferPool::cached() const {
    std::lock_guard lock(mutex_);
    return free_.size();
}

std::size_t BufferPool::cached_large() const {
    std::lock_guard lock(mutex_);
    std::size_t total = 0;
    for (const auto& [size_class, bucket] : large_) total += bucket.size();
    return total;
}

void BufferPool::recycle(std::unique_ptr<Byte[]> memory, std::size_t capacity) {
    std::lock_guard lock(mutex_);
    if (capacity == block_size_) {
        if (free_.size() < max_cached_) free_.push_back(std::move(memory));
        return;
    }
    auto& bucket = large_[capacity];
    if (bucket.size() < kLargePerClass) bucket.push_back(std::move(memory));
}

}  // namespace zephyr
