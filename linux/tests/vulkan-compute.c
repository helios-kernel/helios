/*
 * End-to-end Linux Vulkan compute dispatch test for virtio-gpu Venus.
 *
 * Linked unmodified against libvulkan.so.1 so the Vulkan loader discovers
 * Mesa's libvulkan_virtio.so through /dev/dri/renderD128 and /sys PCI
 * topology, enumerates the Venus physical device, allocates and maps
 * HOST_VISIBLE|HOST_COHERENT memory, dispatches a compute shader, waits on
 * a fence (and Vulkan 1.2 timeline semaphore when supported), and verifies
 * every output element.
 */

#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <vulkan/vulkan.h>

#define ELEMENT_COUNT 64u

/*
 * SPIR-V 1.0 compute shader compiled and validated by naga from
 * programs/gpu-test/src/compute.wgsl:
 *
 *   @group(0) @binding(0) var<storage, read_write> values: array<u32>;
 *   @compute @workgroup_size(1)
 *   fn main(@builtin(global_invocation_id) id: vec3<u32>) {
 *       values[id.x] = values[id.x] * 3u + 7u;
 *   }
 */
static const uint32_t COMPUTE_SPV[] = {
    0x07230203u, 0x00010000u, 0x0000001cu, 0x0000001du, 0x00000000u, 0x00020011u,
    0x00000001u, 0x000b000au, 0x5f565053u, 0x5f52484bu, 0x726f7473u, 0x5f656761u,
    0x66667562u, 0x735f7265u, 0x61726f74u, 0x635f6567u, 0x7373616cu, 0x00000000u,
    0x0006000bu, 0x00000001u, 0x4c534c47u, 0x6474732eu, 0x3035342eu, 0x00000000u,
    0x0003000eu, 0x00000000u, 0x00000001u, 0x0006000fu, 0x00000005u, 0x0000000du,
    0x6e69616du, 0x00000000u, 0x0000000au, 0x00060010u, 0x0000000du, 0x00000011u,
    0x00000001u, 0x00000001u, 0x00000001u, 0x00040047u, 0x00000004u, 0x00000006u,
    0x00000004u, 0x00040047u, 0x00000006u, 0x00000022u, 0x00000000u, 0x00040047u,
    0x00000006u, 0x00000021u, 0x00000000u, 0x00030047u, 0x00000007u, 0x00000002u,
    0x00050048u, 0x00000007u, 0x00000000u, 0x00000023u, 0x00000000u, 0x00040047u,
    0x0000000au, 0x0000000bu, 0x0000001cu, 0x00020013u, 0x00000002u, 0x00040015u,
    0x00000003u, 0x00000020u, 0x00000000u, 0x0003001du, 0x00000004u, 0x00000003u,
    0x00040017u, 0x00000005u, 0x00000003u, 0x00000003u, 0x0003001eu, 0x00000007u,
    0x00000004u, 0x00040020u, 0x00000008u, 0x0000000cu, 0x00000007u, 0x0004003bu,
    0x00000008u, 0x00000006u, 0x0000000cu, 0x00040020u, 0x0000000bu, 0x00000001u,
    0x00000005u, 0x0004003bu, 0x0000000bu, 0x0000000au, 0x00000001u, 0x00030021u,
    0x0000000eu, 0x00000002u, 0x00040020u, 0x0000000fu, 0x0000000cu, 0x00000004u,
    0x0004002bu, 0x00000003u, 0x00000010u, 0x00000000u, 0x0004002bu, 0x00000003u,
    0x00000012u, 0x00000003u, 0x0004002bu, 0x00000003u, 0x00000013u, 0x00000007u,
    0x00040020u, 0x00000016u, 0x0000000cu, 0x00000003u, 0x00050036u, 0x00000002u,
    0x0000000du, 0x00000000u, 0x0000000eu, 0x000200f8u, 0x00000009u, 0x0004003du,
    0x00000005u, 0x0000000cu, 0x0000000au, 0x00050041u, 0x0000000fu, 0x00000011u,
    0x00000006u, 0x00000010u, 0x000200f9u, 0x00000014u, 0x000200f8u, 0x00000014u,
    0x00050051u, 0x00000003u, 0x00000015u, 0x0000000cu, 0x00000000u, 0x00050051u,
    0x00000003u, 0x00000017u, 0x0000000cu, 0x00000000u, 0x00050041u, 0x00000016u,
    0x00000018u, 0x00000011u, 0x00000017u, 0x0004003du, 0x00000003u, 0x00000019u,
    0x00000018u, 0x00050084u, 0x00000003u, 0x0000001au, 0x00000019u, 0x00000012u,
    0x00050080u, 0x00000003u, 0x0000001bu, 0x0000001au, 0x00000013u, 0x00050041u,
    0x00000016u, 0x0000001cu, 0x00000011u, 0x00000015u, 0x0003003eu, 0x0000001cu,
    0x0000001bu, 0x000100fdu, 0x00010038u,
};

static void check_vk(VkResult res, const char *step) {
    if (res != VK_SUCCESS) {
        fprintf(stderr, "vulkan-compute: %s failed with VkResult=%d\n", step, (int)res);
        exit(1);
    }
}

static uint32_t find_memory_type(
    const VkPhysicalDeviceMemoryProperties *props,
    uint32_t type_bits,
    VkMemoryPropertyFlags required
) {
    for (uint32_t i = 0; i < props->memoryTypeCount; i++) {
        if ((type_bits & (1u << i)) != 0 &&
            (props->memoryTypes[i].propertyFlags & required) == required) {
            return i;
        }
    }
    fprintf(stderr, "vulkan-compute: no matching memory type (bits=0x%x req=0x%x)\n",
            type_bits, (unsigned)required);
    exit(1);
}

int main(void) {
    VkApplicationInfo app_info = {
        .sType = VK_STRUCTURE_TYPE_APPLICATION_INFO,
        .pApplicationName = "helios-vulkan-compute",
        .applicationVersion = VK_MAKE_VERSION(1, 0, 0),
        .pEngineName = "helios",
        .engineVersion = VK_MAKE_VERSION(1, 0, 0),
        .apiVersion = VK_API_VERSION_1_2,
    };

    VkInstanceCreateInfo inst_info = {
        .sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO,
        .pApplicationInfo = &app_info,
    };

    VkInstance instance = VK_NULL_HANDLE;
    check_vk(vkCreateInstance(&inst_info, NULL, &instance), "vkCreateInstance");

    uint32_t dev_count = 0;
    check_vk(vkEnumeratePhysicalDevices(instance, &dev_count, NULL),
             "vkEnumeratePhysicalDevices(count)");
    if (dev_count == 0) {
        fprintf(stderr, "vulkan-compute: no Vulkan physical devices found\n");
        return 1;
    }

    VkPhysicalDevice *devs = calloc(dev_count, sizeof(*devs));
    if (!devs) {
        fprintf(stderr, "vulkan-compute: out of memory\n");
        return 1;
    }
    check_vk(vkEnumeratePhysicalDevices(instance, &dev_count, devs),
             "vkEnumeratePhysicalDevices(list)");

    VkPhysicalDevice phys = devs[0];
    VkPhysicalDeviceProperties props;
    vkGetPhysicalDeviceProperties(phys, &props);
    printf("vulkan-compute:device=%s\n", props.deviceName);
    fflush(stdout);
    free(devs);

    uint32_t qf_count = 0;
    vkGetPhysicalDeviceQueueFamilyProperties(phys, &qf_count, NULL);
    VkQueueFamilyProperties *qf_props = calloc(qf_count, sizeof(*qf_props));
    if (!qf_props) {
        return 1;
    }
    vkGetPhysicalDeviceQueueFamilyProperties(phys, &qf_count, qf_props);
    uint32_t queue_family = UINT32_MAX;
    for (uint32_t i = 0; i < qf_count; i++) {
        if ((qf_props[i].queueFlags & VK_QUEUE_COMPUTE_BIT) != 0) {
            queue_family = i;
            break;
        }
    }
    free(qf_props);
    if (queue_family == UINT32_MAX) {
        fprintf(stderr, "vulkan-compute: no compute queue family\n");
        return 1;
    }

    VkPhysicalDeviceTimelineSemaphoreFeatures timeline_supported = {
        .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_TIMELINE_SEMAPHORE_FEATURES,
    };
    VkPhysicalDeviceFeatures2 features2 = {
        .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_FEATURES_2,
        .pNext = &timeline_supported,
    };
    vkGetPhysicalDeviceFeatures2(phys, &features2);
    int use_timeline = (props.apiVersion >= VK_API_VERSION_1_2) &&
                       (timeline_supported.timelineSemaphore == VK_TRUE);

    VkPhysicalDeviceTimelineSemaphoreFeatures timeline_enable = {
        .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_TIMELINE_SEMAPHORE_FEATURES,
        .timelineSemaphore = VK_TRUE,
    };

    float queue_priority = 1.0f;
    VkDeviceQueueCreateInfo queue_info = {
        .sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO,
        .queueFamilyIndex = queue_family,
        .queueCount = 1,
        .pQueuePriorities = &queue_priority,
    };
    VkDeviceCreateInfo dev_info = {
        .sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO,
        .pNext = use_timeline ? &timeline_enable : NULL,
        .queueCreateInfoCount = 1,
        .pQueueCreateInfos = &queue_info,
    };

    VkDevice device = VK_NULL_HANDLE;
    check_vk(vkCreateDevice(phys, &dev_info, NULL, &device), "vkCreateDevice");

    VkQueue queue = VK_NULL_HANDLE;
    vkGetDeviceQueue(device, queue_family, 0, &queue);

    const VkDeviceSize buf_bytes = ELEMENT_COUNT * sizeof(uint32_t);
    VkBufferCreateInfo buf_info = {
        .sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO,
        .size = buf_bytes,
        .usage = VK_BUFFER_USAGE_STORAGE_BUFFER_BIT,
        .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
    };
    VkBuffer buffer = VK_NULL_HANDLE;
    check_vk(vkCreateBuffer(device, &buf_info, NULL, &buffer), "vkCreateBuffer");

    VkMemoryRequirements mem_reqs;
    vkGetBufferMemoryRequirements(device, buffer, &mem_reqs);

    VkPhysicalDeviceMemoryProperties mem_props;
    vkGetPhysicalDeviceMemoryProperties(phys, &mem_props);
    uint32_t mem_type = find_memory_type(
        &mem_props,
        mem_reqs.memoryTypeBits,
        VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT
    );

    VkMemoryAllocateInfo alloc_info = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
        .allocationSize = mem_reqs.size,
        .memoryTypeIndex = mem_type,
    };
    VkDeviceMemory memory = VK_NULL_HANDLE;
    check_vk(vkAllocateMemory(device, &alloc_info, NULL, &memory), "vkAllocateMemory");
    check_vk(vkBindBufferMemory(device, buffer, memory, 0), "vkBindBufferMemory");

    void *mapped = NULL;
    check_vk(vkMapMemory(device, memory, 0, buf_bytes, 0, &mapped), "vkMapMemory(write)");
    uint32_t *values = (uint32_t *)mapped;
    for (uint32_t i = 0; i < ELEMENT_COUNT; i++) {
        values[i] = i + 1u;
    }
    vkUnmapMemory(device, memory);
    printf("vulkan-compute:mapped-input\n");
    fflush(stdout);

    VkShaderModuleCreateInfo shader_info = {
        .sType = VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO,
        .codeSize = sizeof(COMPUTE_SPV),
        .pCode = COMPUTE_SPV,
    };
    VkShaderModule shader = VK_NULL_HANDLE;
    check_vk(vkCreateShaderModule(device, &shader_info, NULL, &shader),
             "vkCreateShaderModule");

    VkDescriptorSetLayoutBinding binding = {
        .binding = 0,
        .descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,
        .descriptorCount = 1,
        .stageFlags = VK_SHADER_STAGE_COMPUTE_BIT,
    };
    VkDescriptorSetLayoutCreateInfo dsl_info = {
        .sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO,
        .bindingCount = 1,
        .pBindings = &binding,
    };
    VkDescriptorSetLayout dsl = VK_NULL_HANDLE;
    check_vk(vkCreateDescriptorSetLayout(device, &dsl_info, NULL, &dsl),
             "vkCreateDescriptorSetLayout");

    VkPipelineLayoutCreateInfo pl_info = {
        .sType = VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO,
        .setLayoutCount = 1,
        .pSetLayouts = &dsl,
    };
    VkPipelineLayout pipeline_layout = VK_NULL_HANDLE;
    check_vk(vkCreatePipelineLayout(device, &pl_info, NULL, &pipeline_layout),
             "vkCreatePipelineLayout");

    VkComputePipelineCreateInfo pipe_info = {
        .sType = VK_STRUCTURE_TYPE_COMPUTE_PIPELINE_CREATE_INFO,
        .stage = {
            .sType = VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO,
            .stage = VK_SHADER_STAGE_COMPUTE_BIT,
            .module = shader,
            .pName = "main",
        },
        .layout = pipeline_layout,
    };
    VkPipeline pipeline = VK_NULL_HANDLE;
    check_vk(vkCreateComputePipelines(device, VK_NULL_HANDLE, 1, &pipe_info, NULL, &pipeline),
             "vkCreateComputePipelines");

    VkDescriptorPoolSize pool_size = {
        .type = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,
        .descriptorCount = 1,
    };
    VkDescriptorPoolCreateInfo pool_info = {
        .sType = VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO,
        .maxSets = 1,
        .poolSizeCount = 1,
        .pPoolSizes = &pool_size,
    };
    VkDescriptorPool desc_pool = VK_NULL_HANDLE;
    check_vk(vkCreateDescriptorPool(device, &pool_info, NULL, &desc_pool),
             "vkCreateDescriptorPool");

    VkDescriptorSetAllocateInfo ds_alloc = {
        .sType = VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO,
        .descriptorPool = desc_pool,
        .descriptorSetCount = 1,
        .pSetLayouts = &dsl,
    };
    VkDescriptorSet desc_set = VK_NULL_HANDLE;
    check_vk(vkAllocateDescriptorSets(device, &ds_alloc, &desc_set),
             "vkAllocateDescriptorSets");

    VkDescriptorBufferInfo dbi = {
        .buffer = buffer,
        .offset = 0,
        .range = buf_bytes,
    };
    VkWriteDescriptorSet write_ds = {
        .sType = VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET,
        .dstSet = desc_set,
        .dstBinding = 0,
        .descriptorCount = 1,
        .descriptorType = VK_DESCRIPTOR_TYPE_STORAGE_BUFFER,
        .pBufferInfo = &dbi,
    };
    vkUpdateDescriptorSets(device, 1, &write_ds, 0, NULL);

    VkCommandPoolCreateInfo cp_info = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO,
        .queueFamilyIndex = queue_family,
    };
    VkCommandPool cmd_pool = VK_NULL_HANDLE;
    check_vk(vkCreateCommandPool(device, &cp_info, NULL, &cmd_pool), "vkCreateCommandPool");

    VkCommandBufferAllocateInfo cb_alloc = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO,
        .commandPool = cmd_pool,
        .level = VK_COMMAND_BUFFER_LEVEL_PRIMARY,
        .commandBufferCount = 1,
    };
    VkCommandBuffer cmd_buf = VK_NULL_HANDLE;
    check_vk(vkAllocateCommandBuffers(device, &cb_alloc, &cmd_buf),
             "vkAllocateCommandBuffers");

    VkCommandBufferBeginInfo begin_info = {
        .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
        .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT,
    };
    check_vk(vkBeginCommandBuffer(cmd_buf, &begin_info), "vkBeginCommandBuffer");
    vkCmdBindPipeline(cmd_buf, VK_PIPELINE_BIND_POINT_COMPUTE, pipeline);
    vkCmdBindDescriptorSets(cmd_buf, VK_PIPELINE_BIND_POINT_COMPUTE, pipeline_layout,
                            0, 1, &desc_set, 0, NULL);
    vkCmdDispatch(cmd_buf, ELEMENT_COUNT, 1, 1);

    VkMemoryBarrier barrier = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER,
        .srcAccessMask = VK_ACCESS_SHADER_WRITE_BIT,
        .dstAccessMask = VK_ACCESS_HOST_READ_BIT,
    };
    vkCmdPipelineBarrier(
        cmd_buf,
        VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT,
        VK_PIPELINE_STAGE_HOST_BIT,
        0,
        1,
        &barrier,
        0,
        NULL,
        0,
        NULL
    );
    check_vk(vkEndCommandBuffer(cmd_buf), "vkEndCommandBuffer");

    VkFenceCreateInfo fence_info = {
        .sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO,
    };
    VkFence fence = VK_NULL_HANDLE;
    check_vk(vkCreateFence(device, &fence_info, NULL, &fence), "vkCreateFence");

    VkSemaphore timeline_sem = VK_NULL_HANDLE;
    uint64_t wait_val = 1;
    uint64_t signal_val = 2;
    VkPipelineStageFlags wait_stage = VK_PIPELINE_STAGE_COMPUTE_SHADER_BIT;
    VkTimelineSemaphoreSubmitInfo ts_submit = {
        .sType = VK_STRUCTURE_TYPE_TIMELINE_SEMAPHORE_SUBMIT_INFO,
        .waitSemaphoreValueCount = 1,
        .pWaitSemaphoreValues = &wait_val,
        .signalSemaphoreValueCount = 1,
        .pSignalSemaphoreValues = &signal_val,
    };

    if (use_timeline) {
        VkSemaphoreTypeCreateInfo type_info = {
            .sType = VK_STRUCTURE_TYPE_SEMAPHORE_TYPE_CREATE_INFO,
            .semaphoreType = VK_SEMAPHORE_TYPE_TIMELINE,
            .initialValue = 0,
        };
        VkSemaphoreCreateInfo sem_info = {
            .sType = VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO,
            .pNext = &type_info,
        };
        check_vk(vkCreateSemaphore(device, &sem_info, NULL, &timeline_sem),
                 "vkCreateSemaphore(timeline)");
        VkSemaphoreSignalInfo sig_info = {
            .sType = VK_STRUCTURE_TYPE_SEMAPHORE_SIGNAL_INFO,
            .semaphore = timeline_sem,
            .value = wait_val,
        };
        check_vk(vkSignalSemaphore(device, &sig_info), "vkSignalSemaphore");
    }

    VkSubmitInfo submit_info = {
        .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO,
        .pNext = use_timeline ? &ts_submit : NULL,
        .waitSemaphoreCount = use_timeline ? 1u : 0u,
        .pWaitSemaphores = use_timeline ? &timeline_sem : NULL,
        .pWaitDstStageMask = use_timeline ? &wait_stage : NULL,
        .commandBufferCount = 1,
        .pCommandBuffers = &cmd_buf,
        .signalSemaphoreCount = use_timeline ? 1u : 0u,
        .pSignalSemaphores = use_timeline ? &timeline_sem : NULL,
    };
    check_vk(vkQueueSubmit(queue, 1, &submit_info, fence), "vkQueueSubmit");

    if (use_timeline) {
        VkSemaphoreWaitInfo wait_info = {
            .sType = VK_STRUCTURE_TYPE_SEMAPHORE_WAIT_INFO,
            .semaphoreCount = 1,
            .pSemaphores = &timeline_sem,
            .pValues = &signal_val,
        };
        check_vk(vkWaitSemaphores(device, &wait_info, UINT64_MAX), "vkWaitSemaphores");
        uint64_t current = 0;
        check_vk(vkGetSemaphoreCounterValue(device, timeline_sem, &current),
                 "vkGetSemaphoreCounterValue");
        if (current < signal_val) {
            fprintf(stderr, "vulkan-compute: timeline semaphore counter=%" PRIu64 " < %" PRIu64 "\n",
                    current, signal_val);
            return 1;
        }
        printf("vulkan-compute:timeline-semaphore ok\n");
        fflush(stdout);
    }

    check_vk(vkWaitForFences(device, 1, &fence, VK_TRUE, UINT64_MAX), "vkWaitForFences");

    mapped = NULL;
    check_vk(vkMapMemory(device, memory, 0, buf_bytes, 0, &mapped), "vkMapMemory(read)");
    values = (uint32_t *)mapped;
    for (uint32_t i = 0; i < ELEMENT_COUNT; i++) {
        uint32_t expected = (i + 1u) * 3u + 7u;
        if (values[i] != expected) {
            fprintf(stderr, "vulkan-compute: mismatch at [%u]: got %u expected %u\n",
                    i, values[i], expected);
            return 1;
        }
    }
    vkUnmapMemory(device, memory);

    if (timeline_sem != VK_NULL_HANDLE) {
        vkDestroySemaphore(device, timeline_sem, NULL);
    }
    vkDestroyFence(device, fence, NULL);
    vkDestroyCommandPool(device, cmd_pool, NULL);
    vkDestroyDescriptorPool(device, desc_pool, NULL);
    vkDestroyPipeline(device, pipeline, NULL);
    vkDestroyPipelineLayout(device, pipeline_layout, NULL);
    vkDestroyDescriptorSetLayout(device, dsl, NULL);
    vkDestroyShaderModule(device, shader, NULL);
    vkDestroyBuffer(device, buffer, NULL);
    vkFreeMemory(device, memory, NULL);
    vkDestroyDevice(device, NULL);
    vkDestroyInstance(instance, NULL);

    printf("vulkan-compute:ok\n");
    fflush(stdout);
    return 0;
}
