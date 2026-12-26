# What CAR and ATT&CK have

<!-- Made by python -m SSOT.utils.generator.relationship_pages. Do not edit: the next run writes over it. -->

The objects and the relationships of the two sources the model began with: MITRE's data model of CAR, and ATT&CK's data sources. Both are pinned under `SSOT/model/sources/`, CAR at `1b922fe` and ATT&CK's at `5d50f73`. Byakugan's own objects are the 13 of CAR, and they are written in the schema (`SSOT/model/car/objects/`).

## Objects

38, of which 13 are CAR's. An object that both have has the actions of both.

| Object | In | Actions | What it is |
| --- | --- | --- | --- |
| active_directory | ATT&CK | access, create, credential_request, delete, modify | Information associated with the Active Directory service or objects (Such as a user, a group, or a workstation) and activity around them. |
| application_log | ATT&CK | content | Logs from events in third-party applications (mail server, web applications, etc.). |
| authentication | CAR | success, failure, error | An authentication event occurs whenever a user or process attempts to access a privileged system resource. Examples include logging into a system, or elevating privilege. |
| cloud_service | ATT&CK | disable, enumerate, metadata, modify | Information about a service available within a cloud environment. |
| cloud_storage | ATT&CK | access, create, delete, enumerate, metadata, modify | Information associated with data object storage provided by a cloud vendor. |
| cluster | ATT&CK | metadata | Information about a cluster within a containerized environment. |
| command | ATT&CK | execute | Information about commands that can be used through a command-line interface and/or script interpreter. |
| container | ATT&CK | create, enumerate, metadata, start | Information about a container within an environment. |
| drive | ATT&CK | access, create, delete, modify | Information associated with drive storage regions. |
| driver | both | load, metadata, unload | A driver is software that runs in the operating system kernel. Drivers are generally used to allow a computer to communicate with hardware devices but have access to important kernel resources. |
| email | CAR | deliver, block, redirect, quarantine, delete | Email events are at the mail server level. |
| file | both | access, acl_modify, content, create, delete, metadata, modify, read, timestomp, write | A resource for storing information available to a computer program. |
| firewall | ATT&CK | disable, enumerate, metadata, modify | Information associated with the network security system, running locally on an endpoint or remotely in a cloud environment, that monitors and controls incoming and outgoing network traffic based on predetermined security rules. |
| firmware | ATT&CK | modify | Information associated with computer software that provides the low-level control for a device's specific hardware. |
| flow | both | content, create, end, flow, message, start | A sequence of packets from a source computer to a destination, which may be another host, a multicast group, or a broadcast domain. This may be captured at network or host level. |
| group | ATT&CK | create, delete, enumerate, metadata, modify | Information about collections of accounts or permissions within an organization. |
| http | CAR | get, post, put, tunnel | HTTP events represents requests made over the network via the HTTP protocol. |
| image | ATT&CK | create, delete, metadata, modify | Information about a virtual machine image. |
| instance | ATT&CK | create, delete, enumerate, metadata, modify, start, stop | Information about a virtual system within a cloud environment. |
| kernel | ATT&CK | load | Information associated with the operating system kernel of a host. |
| module | both | content, load, metadata, unload | Modules correspond to executable (and potentially non-executable) content, and are loaded as a contiguous region of memory into the address space of a process. Each process will have the main image loaded as a module and shared libraries (DLLs in Windows) and their dependencies. |
| named_pipe | ATT&CK | metadata | Information about mechanisms that allow inter-process communication locally or over the network. A named pipe is usually found as a file and processes attach to it. |
| network_share | ATT&CK | access, create, delete, modify | Information associated with computer resources made available from one host to other hosts on a computer network using protocols such as Server Message Protocol (SMB) and Network File System (NFS). |
| pod | ATT&CK | create, enumerate, metadata, modify | Information about a pod within a containerized environment. |
| process | both | access, create, execute, metadata, modify, terminate | A process is a running program on a computer. |
| registry | both | access, add, create, delete, key_edit, modify, remove, value_edit | The registry is a system-defined database in which applications and system components store and retrieve configuration data. The data stored in the registry varies according to the version of Microsoft Windows. Applications use the registry API to retrieve, modify, or delete registry data. |
| scheduled_job | ATT&CK | create, delete, metadata, modify | Information about scheduled work that run automatically in the background of a computer system (Cron deamon, Task Scheduler, BITS). |
| script | ATT&CK | execute | Information about executable script content, such as data provided by PowerShell logs and/or AMSI |
| sensor_health | ATT&CK | host_status | Information associated with sensors providing data about host system status. |
| service | both | access, create, delete, enumerate, metadata, modify, pause, start, stop | Services, or a service application, can be started automatically at system boot, by a user through the services control panel applet, or by an application that uses service functions. Services can execute even when no user is logged into the system. |
| snapshot | ATT&CK | create, delete, enumerate, metadata, modify | Information associated with the state of a system at a particular point in time. |
| socket | CAR | bind, listen, close | Socket events are low-level events that may or may not result in a flow. Socket listenining events in particular can be helpful in detecting malicious activity. |
| thread | CAR | create, suspend, terminate, remote_create | A thread of execution is the smallest sequence of programmed instructions that can be managed independently by a scheduler, which is typically part of the operating system. A thread is typically a component of a process. Multiple threads can exist within the same process and share resources such as memory, while different processes do not share these resources. The threads of a process share executable code instructions and context, such as the values of variables at any given moment. |
| user_account | ATT&CK | authenticate, create, delete, metadata, modify | The representation of a user, device, service or application that access resources within a network environment. It has login capabilities and can be authenticated by an operating system, application or platform. |
| user_session | both | create, lock, login, logout, metadata, reconnect, terminate, unlock | User sessions are the user activities undertaken on the computer in the course of conducting standard user actions. |
| volume | ATT&CK | create, delete, enumerate, metadata, modify | Information associated with accessible storage areas with a single file system. |
| web_credential | ATT&CK | create, usage | Data describing activity around web authentication credentials such as tokens and cookies |
| wmi | ATT&CK | create, delete, metadata | Information about objects from system classes (such as providers, filters, and consumers) that support Windows Management Instrumentation (WMI) activitites. |

## Relationships

The 243 that ATT&CK's data sources have between two data elements. The verbs of [Byakugan's relationships](../datamodel/Relationships.md) are taken from these.

| From | Verb | To |
| --- | --- | --- |
| application | attempted to authenticate | user |
| application log | contained | application event entries |
| cloud service | attempted to authenticate | user |
| command | executed | script |
| host | blocked connection from | ip, port, process |
| host | blocked connection to | ip, port, process |
| host | blocked listener on | ip, port, process |
| host | blocked port bind on | ip, port, process |
| host | permitted listener on | ip, port, process |
| host | retrieved information about | driver, scheduled job |
| modified | created | cloud storage object |
| network traffic | contained | administration traffic, dns traffic, encrypted traffic, file transfer traffic, mail traffic, remote code execution traffic, web traffic |
| network traffic flow | identified | application layer protocol, network traffic volume, transport layer protocol |
| network traffic flow | originated from | ip, port |
| network traffic flow | responded from | ip, port |
| process | accessed | drive, file, network share, process, windows registry key |
| process | attempted connection from | host, ip, port |
| process | attempted connection to | host, ip, port |
| process | attempted to bind on | port |
| process | attempted to listen on | port |
| process | bound to | port |
| process | connected from | host, ip, port |
| process | connected to | host, ip, port |
| process | created | drive, file, file stream, network share, process, scheduled job, thread, windows registry key, windows registry key value |
| process | deleted | drive, file, network share, scheduled job, windows registry key, windows registry key value |
| process | disabled | scheduled job |
| process | enabled | scheduled job |
| process | executed | api call, command, script, system call |
| process | listed | service |
| process | listened on | port |
| process | loaded | driver, kernel module, module |
| process | modified | drive, file, firmware, network share, process, scheduled job, service, windows registry key, windows registry key value |
| process | requested access to | file, process, windows registry key |
| process | retrieved information about | file, module, service |
| process | unloaded | driver |
| sensor health | contained | host system status |
| user | accessed | ad object, cloud storage bucket, cloud storage object, file, network share, service, windows registry key |
| user | added | firewall rule, user |
| user | attached | disk/volume |
| user | attempted to authenticate from | ip, port |
| user | attempted to authenticate to | application, cloud service, computer |
| user | attempted to use | web credential |
| user | connected from | host, ip, port |
| user | connected to | host, ip, port |
| user | created | ad object, cloud storage bucket, cloud storage object, container, group, image, instance, logon session, network share, pod, process, scheduled job, service, snapshot, user, volume, web credential, wmi object |
| user | created logon session from | ip, port |
| user | deleted | ad object, cloud storage bucket, cloud storage object, file, group, image, instance, network share, scheduled job, snapshot, user, volume, windows registry key, wmi object |
| user | deployed container in | pod |
| user | described | instances |
| user | detached | disk/volume |
| user | disabled | cloud service, firewall, scheduled job, user |
| user | enabled | scheduled job, user |
| user | executed | command |
| user | granted access to | user |
| user | listed | cloud service, cloud storage buckets, cloud storage objects, containers, firewall, firewall rule, group, instances, pods, service, snapshot, volume |
| user | locked | user |
| user | logged off from | application, cloud service, computer, ip, port |
| user | modified | ad object, cloud service, cloud storage bucket, file, firewall rule, firmware, group, image, instance, network share, pod, scheduled job, service, service principal, snapshot, user, volume, windows registry key, windows registry key value |
| user | powered off | instance |
| user | ran | instance |
| user | redeployed | instance |
| user | removed | firewall rule, user |
| user | removed access from | user |
| user | requested | ad credential |
| user | requested access to | ad object, file, service, windows registry key |
| user | requested modification of | user |
| user | retrieved information about | cloud service, cloud storage, cluster, container, file, firewall, group, image, instance, logon session, module, named pipe, pod, process, service, snapshot, user, volume, wmi object |
| user | started | container, instance |
| user | stopped | instance |
| user | terminated | instance, logon session, process |
| user | unlocked | user |
| user | updated | instance |
| user | viewed | instance |
