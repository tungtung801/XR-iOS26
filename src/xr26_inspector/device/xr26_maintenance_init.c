/* RAM-only diagnostic service. No restore, partition, migration or SEP operations. */
#include <sys/param.h>
#include <sys/mount.h>
#include <sys/sysctl.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <errno.h>
#include <stdarg.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/sockio.h>
#include <net/if.h>
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/IOReturn.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

extern char **environ;
/* API declarations documented in Apple's IOUSBDeviceControllerLib.h (APSL 2.0),
 * mirrored at nabla-c0d3/iphone-dataprotection/ramdisk_tools/. Symbols are checked
 * against each actual ramdisk, rather than assuming an old USB ABI. */
typedef struct __IOUSBDeviceController *XRUSBController;
typedef struct __IOUSBDeviceDescription *XRUSBDescription;
extern IOReturn IOUSBDeviceControllerCreateWithService(CFAllocatorRef,io_service_t,XRUSBController *);
extern XRUSBDescription IOUSBDeviceDescriptionCreateFromControllerWithType(CFAllocatorRef,XRUSBController,CFStringRef);
extern void IOUSBDeviceDescriptionSetSerialString(XRUSBDescription,CFStringRef);
extern IOReturn IOUSBDeviceControllerSetDescription(XRUSBController,XRUSBDescription);
static FILE *ram_log=NULL;
static void logline(const char *fmt,...) {
    va_list a; va_start(a,fmt); vprintf(fmt,a); va_end(a);
    if(ram_log) { va_start(a,fmt); vfprintf(ram_log,fmt,a); va_end(a); fflush(ram_log); }
}
#define printf logline
static int usb_init(void) {
    int s=socket(AF_INET,SOCK_DGRAM,0);
    if(s>=0) { struct ifreq r; memset(&r,0,sizeof(r)); strcpy(r.ifr_name,"lo0");
        if(ioctl(s,SIOCGIFFLAGS,&r)==0) { r.ifr_flags|=IFF_UP;
            printf("XRDIAG_LOOPBACK rc=%d\n",ioctl(s,SIOCSIFFLAGS,&r)); } close(s); }
    io_service_t service=IO_OBJECT_NULL;
    for(int attempt=0;attempt<20 && !service;attempt++) {
        CFMutableDictionaryRef match=IOServiceMatching("IOUSBDeviceController");
        if(!match) { printf("XRDIAG_USB_MATCH_DICTIONARY unavailable\n"); return -3; }
        service=IOServiceGetMatchingService(MACH_PORT_NULL,match);
        printf("XRDIAG_USB_SERVICE attempt=%d found=%d\n",attempt,service!=IO_OBJECT_NULL);
        if(!service)sleep(1);
    }
    if(!service)return -4;
    XRUSBController controller=NULL;
    printf("XRDIAG_USB_CONTROLLER_WITH_SERVICE_ENTER\n");
    IOReturn rc=IOUSBDeviceControllerCreateWithService(kCFAllocatorDefault,service,&controller);
    IOObjectRelease(service);
    printf("XRDIAG_USB_CONTROLLER_WITH_SERVICE rc=0x%x\n",rc);
    if(rc!=0 || !controller)return -1;
    printf("XRDIAG_USB_MUX_DESCRIPTION_FROM_CONTROLLER_ENTER type=standardMuxOnly\n");
    XRUSBDescription desc=IOUSBDeviceDescriptionCreateFromControllerWithType(kCFAllocatorDefault,controller,CFSTR("standardMuxOnly"));
    if(!desc) { printf("XRDIAG_USB_MUX_DESCRIPTION unavailable\n"); return -2; }
    printf("XRDIAG_USB_SERIAL_SET_ENTER\n");
    IOUSBDeviceDescriptionSetSerialString(desc,CFSTR("XR26-RAM-DIAG"));
    printf("XRDIAG_USB_DESCRIPTION_SET_ENTER\n");
    IOReturn result=IOUSBDeviceControllerSetDescription(controller,desc);
    printf("XRDIAG_USB_DESCRIPTION rc=0x%x (enumeration unverified)\n",result);
    CFRelease(desc);
    return result;
}
static void info(const char *key) {
    char value[512]; size_t n=sizeof(value);
    if (sysctlbyname(key,value,&n,NULL,0)==0)
        printf("XRDIAG_SYSCTL %s=%.*s\n",key,(int)n,value);
}
static void path_stat(const char *path) {
    struct stat value;
    if(stat(path,&value)==0)
        printf("XRDIAG_PATH path=%s uid=%u gid=%u mode=%04o\n",path,
               (unsigned)value.st_uid,(unsigned)value.st_gid,(unsigned)(value.st_mode&07777));
    else
        printf("XRDIAG_PATH path=%s stat_errno=%d\n",path,errno);
}
static void system_version(void) {
    const char *path="/System/Library/CoreServices/SystemVersion.plist";
    FILE *file=fopen(path,"rb");
    if(!file) { printf("XRDIAG_USERLAND_ERROR open=%s errno=%d\n",path,errno); return; }
    if(fseek(file,0,SEEK_END)!=0) { fclose(file); printf("XRDIAG_USERLAND_ERROR seek\n"); return; }
    long size=ftell(file);
    if(size<=0 || size>1024*1024 || fseek(file,0,SEEK_SET)!=0) {
        fclose(file); printf("XRDIAG_USERLAND_ERROR size=%ld\n",size); return;
    }
    unsigned char *bytes=malloc((size_t)size);
    if(!bytes) { fclose(file); printf("XRDIAG_USERLAND_ERROR alloc\n"); return; }
    size_t count=fread(bytes,1,(size_t)size,file);fclose(file);
    if(count!=(size_t)size) { free(bytes); printf("XRDIAG_USERLAND_ERROR read\n"); return; }
    CFDataRef data=CFDataCreate(kCFAllocatorDefault,bytes,(CFIndex)size);free(bytes);
    if(!data) { printf("XRDIAG_USERLAND_ERROR CFData\n"); return; }
    CFErrorRef error=NULL;
    CFPropertyListRef plist=CFPropertyListCreateWithData(kCFAllocatorDefault,data,kCFPropertyListImmutable,NULL,&error);
    CFRelease(data);
    if(!plist || CFGetTypeID(plist)!=CFDictionaryGetTypeID()) {
        printf("XRDIAG_USERLAND_ERROR plist\n");
        if(plist)CFRelease(plist);
        if(error)CFRelease(error);
        return;
    }
    CFDictionaryRef dict=(CFDictionaryRef)plist;
    CFStringRef version=CFDictionaryGetValue(dict,CFSTR("ProductVersion"));
    CFStringRef build=CFDictionaryGetValue(dict,CFSTR("ProductBuildVersion"));
    char v[64]="unknown",b[64]="unknown";
    if(version && CFGetTypeID(version)==CFStringGetTypeID())CFStringGetCString(version,v,sizeof(v),kCFStringEncodingUTF8);
    if(build && CFGetTypeID(build)==CFStringGetTypeID())CFStringGetCString(build,b,sizeof(b),kCFStringEncodingUTF8);
    printf("XRDIAG_USERLAND version=%s build=%s source=%s\n",v,b,path);
    CFRelease(plist);if(error)CFRelease(error);
}
static void setup_root_ssh(void) {
    char *margs[]={"/sbin/mount","-u","-w","/",NULL};
    pid_t mpid=0; int mrc=posix_spawn(&mpid,margs[0],NULL,NULL,margs,environ);
    int mstatus=-1;
    if(mrc==0 && mpid>0)waitpid(mpid,&mstatus,0);
    printf("XRDIAG_ROOT_RW spawn_rc=%d status=%d\n",mrc,mstatus);
    (void)chmod("/private/var/mobile",0755);
    (void)chown("/private/var/mobile",501,20);
    (void)mkdir("/private/var/root",0755);
    (void)chown("/private/var/root",0,0);
    (void)chmod("/private/var/root",0755);
    (void)mkdir("/private/var/root/.ssh",0700);
    (void)chown("/private/var/root/.ssh",0,0);
    (void)chmod("/private/var/root/.ssh",0700);
    FILE *src=fopen("/private/var/mobile/.ssh/authorized_keys","rb");
    if(!src){printf("XRDIAG_ROOT_SSH copy_src_failed errno=%d\n",errno);return;}
    FILE *dst=fopen("/private/var/root/.ssh/authorized_keys","wb");
    if(!dst){printf("XRDIAG_ROOT_SSH copy_dst_failed errno=%d\n",errno);fclose(src);return;}
    char buf[2048]; size_t n;
    while((n=fread(buf,1,sizeof(buf),src))>0)fwrite(buf,1,n,dst);
    fclose(src); fclose(dst);
    (void)chown("/private/var/root/.ssh/authorized_keys",0,0);
    (void)chmod("/private/var/root/.ssh/authorized_keys",0600);
    path_stat("/private/var/root");
    path_stat("/private/var/root/.ssh");
    path_stat("/private/var/root/.ssh/authorized_keys");
    printf("XRDIAG_ROOT_SSH ready=1\n");
}

int main(int argc,char **argv) {
    int console=open("/dev/console",O_WRONLY|O_NOCTTY);
    if (console>=0) { dup2(console,1); dup2(console,2); if(console>2)close(console); }
    setvbuf(stdout,NULL,_IONBF,0); setvbuf(stderr,NULL,_IONBF,0);
    if(argc==2 && strcmp(argv[1],"--usb-worker")==0) {
        printf("XRDIAG_USB_WORKER_START pid=%d\n",getpid());
        int result=usb_init();
        printf("XRDIAG_USB_WORKER_DONE result=%d\n",result);
        for(;;)sleep(60);
    }
    struct utsname u; struct statfs root;
    const char *test=getenv("XRDIAG_TEST_ID");
    printf("XRDIAG_START protocol=7 test=%s pid=%d uid=%d\n",test?test:"unspecified",getpid(),getuid());
    if(uname(&u)==0)printf("XRDIAG_UNAME %s %s %s\n",u.sysname,u.release,u.version);
    info("kern.osversion"); info("hw.model"); info("hw.machine");
    system_version();
    if(statfs("/",&root)!=0 || strncmp(root.f_mntfromname,"/dev/md",7)!=0) {
        printf("XRDIAG_STOP root is not verified as a memory disk; SSH not started\n");
        for(;;)sleep(60);
    }
    /* USB discovery must not depend on the synchronous RAM-root remount
     * or SSH setup. Keep the verified memory-disk guard above this spawn. */
    char *usbargs[]={"/usr/local/bin/xrdiag","--usb-worker",NULL};
    pid_t usbchild=0;int usberr=posix_spawn(&usbchild,usbargs[0],NULL,NULL,usbargs,environ);
    printf("XRDIAG_USB_WORKER_SPAWN rc=%d pid=%d\n",usberr,usbchild);
    ram_log=fopen("/private/var/log/xrdiag.log","a");
    printf("XRDIAG_RAM_ROOT source=%s type=%s readonly=%d\n",root.f_mntfromname,root.f_fstypename,!!(root.f_flags&MNT_RDONLY));
    if(!ram_log)printf("XRDIAG_RAM_LOG unavailable errno=%d; UART remains active\n",errno);
    path_stat("/var/mobile");
    path_stat("/private/var/mobile");
    path_stat("/private/var/mobile/.ssh");
    path_stat("/private/var/mobile/.ssh/authorized_keys");
    setup_root_ssh();
    struct statfs *mounts=NULL; int count=getmntinfo(&mounts,MNT_NOWAIT);
    for(int i=0;i<count;i++)printf("XRDIAG_MOUNT %s %s %s\n",mounts[i].f_mntfromname,mounts[i].f_mntonname,mounts[i].f_fstypename);
    printf("XRDIAG_POLICY no-restore-services; mount list reported above\n");
    char *args[]={"/usr/local/bin/dropbear","-F","-E","-s","-P","/dev/null",
                  "-r","/etc/dropbear/dropbear_rsa_host_key","-p","22",NULL};
    pid_t child=0; int err=posix_spawn(&child,args[0],NULL,NULL,args,environ);
    printf("XRDIAG_SSH_SPAWN rc=%d pid=%d (spawn is not an SSH readiness claim)\n",err,child);
    printf("XRDIAG_DIAGNOSTICS_DONE test=%s status=main-and-root-reported\n",test?test:"unspecified");
    pid_t surveychild=0;
    if(getenv("XRDIAG_IO_SURVEY") && strcmp(getenv("XRDIAG_IO_SURVEY"),"1")==0) {
        char *surveyargs[]={"/usr/local/bin/ioservice_capture",NULL};
        int surveyerr=posix_spawn(&surveychild,surveyargs[0],NULL,NULL,surveyargs,environ);
        printf("XRDIAG_IO_SURVEY_SPAWN rc=%d pid=%d\n",surveyerr,surveychild);
    }
    printf("XRDIAG_DONE test=%s status=diagnostics-emitted usb-spawn=%d ssh-spawn=%d\n",test?test:"unspecified",usberr,err);
    for(unsigned int n=0;;n++) {
        if(child>0) { int status=0; if(waitpid(child,&status,WNOHANG)==child) {
            printf("XRDIAG_SSH_EXIT status=%d\n",status); child=0; } }
        if(surveychild>0) { int status=0; if(waitpid(surveychild,&status,WNOHANG)==surveychild) {
            printf("XRDIAG_IO_SURVEY_EXIT status=%d\n",status); surveychild=0; } }
        struct timespec now;
        if(clock_gettime(CLOCK_MONOTONIC,&now)==0)
            printf("XRDIAG_HEARTBEAT version=5 tick=%u monotonic_ns=%llu pid=%d\n",
                   n,(unsigned long long)now.tv_sec*1000000000ULL+(unsigned long long)now.tv_nsec,getpid());
        else
            printf("XRDIAG_HEARTBEAT version=5 tick=%u clock_error=%d pid=%d\n",n,errno,getpid());
        sleep(2);
    }
}
