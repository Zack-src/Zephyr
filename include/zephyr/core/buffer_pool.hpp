#pragma once

#include <cstddef>
#include <map>
#include <memory>
#include <mutex>
#include <vector>

#include "zephyr/core/types.hpp"

namespace zephyr {

class BufferPool;

class PooledBuffer {
public:
    PooledBuffer() noexcept = default;
    PooledBuffer(const PooledBuffer&) = delete;
    PooledBuffer& operator=(const PooledBuffer&) = delete;
    PooledBuffer(PooledBuffer&& other) noexcept;
    PooledBuffer& operator=(PooledBuffer&& other) noexcept;
    ~PooledBuffer() { release(); }

    Byte* data() noexcept { return memory_.get(); }
    const Byte* data() const noexcept { return memory_.get(); }
    std::size_t capacity() const noexcept { return capacity_; }
    explicit operator bool() const noexcept { return memory_ != nullptr; }

    MutableBufferView span(std::size_t size) noexcept { return {memory_.get(), size}; }

    void release() noexcept;

private:
    friend class BufferPool;

    std::unique_ptr<Byte[]> memory_;
    std::size_t capacity_ = 0;
    BufferPool* pool_ = nullptr;
};

class BufferPool {
public:
    static constexpr std::size_t kMaxLargeClass = 64 * 1024 * 1024;
    static constexpr std::size_t kLargePerClass = 4;

    explicit BufferPool(std::size_t block_size, std::size_t preallocate = 0, std::size_t max_cached = 1024);
    BufferPool(const BufferPool&) = delete;
    BufferPool& operator=(const BufferPool&) = delete;

    PooledBuffer acquire(std::size_t min_capacity = 0);

    std::size_t block_size() const noexcept { return block_size_; }
    std::size_t cached() const;
    std::size_t cached_large() const;

private:
    friend class PooledBuffer;

    void recycle(std::unique_ptr<Byte[]> memory, std::size_t capacity);

    std::size_t block_size_;
    std::size_t max_cached_;
    mutable std::mutex mutex_;
    std::vector<std::unique_ptr<Byte[]>> free_;
    std::map<std::size_t, std::vector<std::unique_ptr<Byte[]>>> large_;
};

}  // namespace zephyr
