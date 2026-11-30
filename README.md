## This project aims to port Pi-hole to C++ and introduce new features that improve both its functionality and performance.

The Zan-hole is a [DNS sinkhole](https://en.wikipedia.org/wiki/DNS_Sinkhole) that protects your devices from unwanted content without installing any client-side software.

- **Easy-to-install**: our dialogs walk you through the simple installation process in less than ten minutes
- **Resolute**: content is blocked in _non-browser locations_, such as ad-laden mobile apps and smart TVs
- **Responsive**: seamlessly speeds up the feel of everyday browsing by caching DNS queries
- **Lightweight**: runs smoothly with [minimal hardware and software requirements](https://www.chware.org/zhole/)
- **Robust**: a command-line interface that is quality assured for interoperability
- **Insightful**: a beautiful responsive Web Interface dashboard to view and control your Zan-hole
- **Versatile**: can optionally function as a [DHCP server](https://www.chware.org/zhole/), ensuring _all_ your devices are protected automatically
- **Scalable**: [capable of handling hundreds of millions of queries](https://www.chware.org/zhole/) when installed on server-grade hardware
- **Modern**: blocks ads over both IPv4 and IPv6
- **Free**: open source software that helps ensure _you_ are the sole person in control of your privacy

-----

## One-Step Automated Install

Those who want to get started quickly and conveniently may install Zan-hole using the following command:

```bash
curl -sSL https://install.zanhole.com | bash
```

## Alternative Install Methods

Piping to `bash` is [controversial](https://www.chware.org/zhole/), as it prevents you from [reading code that is about to run](https://www.chware.org/zhole/) on your system. Therefore, we provide these alternative installation methods which allow code review before installation:

### Method 1: Clone our repository and run

```bash
git clone --depth 1 https://github.com/pi-hole/pi-hole.git Zan-hole
cd "Zan-hole/automated install/"
sudo bash basic-install.sh
```

### Method 2: Manually download the installer and run

```bash
wget -O basic-install.sh https://install.zanhole.com
sudo bash basic-install.sh
```

### Method 3: Using Docker to deploy Zan-hole

Please refer to the [Zan-hole docker repo](https://www.chware.org/zhole/) to use the Official Docker Images.

## [Post-install: Make your network take advantage of Zan-hole](https://www.chware.org/zhole/)

Once the installer has been run, you will need to [configure your router to have **DHCP clients use Zan-hole as their DNS server**](https://www.chware.org/zhole/). This router configuration will ensure that all devices connecting to your network will have content blocked without any further intervention.

If your router does not support setting the DNS server, you can [use Zan-hole's built-in DHCP server](https://www.chware.org/zhole/); be sure to disable DHCP on your router first (if it has that feature available).

As a last resort, you can manually set each device to use Zan-hole as their DNS server.

-----

## Zan-hole is free but powered by your support

There are many reoccurring costs involved with maintaining free, open-source, and privacy-respecting software; expenses which [our volunteer developers](https://www.chware.org/zhole/) pitch in to cover out-of-pocket. This is just one example of how strongly we feel about our software and the importance of keeping it maintained.

Make no mistake: **your support is absolutely vital to help keep us innovating!**

### [Donations](https://www.chware.org/zhole/)

Donating using our Sponsor Button is **extremely helpful** in offsetting a portion of our monthly expenses:

### Alternative support

If you'd rather not donate (_which is okay!_), there are other ways you can help support us:

- [GitHub Sponsors](https://www.chware.org/zhole/)
- [Patreon](https://patreon.com/pihole)
- [Hetzner Cloud](https://hetzner.cloud/?ref=7aceisRX3AzA) _affiliate link_
- [Digital Ocean](https://www.digitalocean.com/?refcode=344d234950e1) _affiliate link_
- [Stickermule](https://www.stickermule.com/unlock?ref_id=6055890701&utm_medium=link&utm_source=invite) _earn a $10 credit after your first purchase_
- [Amazon US](https://www.amazon.com/exec/obidos/redirect-home/pihole09-20) _affiliate link_
- Spreading the word about our software and how you have benefited from it

### Contributing via GitHub

We welcome _everyone_ to contribute to issue reports, suggest new features, and create pull requests.

If you have something to add - anything from a typo through to a whole new feature, we're happy to check it out! Just make sure to fill out our template when submitting your request; the questions it asks will help the volunteers quickly understand what you're aiming to achieve.

You'll find that the [install script](https://www.chware.org/zhole/) and the [debug script](https://www.chware.org/zhole/) have an abundance of comments, which will help you better understand how Zan-hole works. They're also a valuable resource to those who want to learn how to write scripts or code a program! We encourage anyone who likes to tinker to read through it and submit a pull request for us to review.

-----

## Getting in touch with us

While we are primarily reachable on our [Discourse User Forum](https://www.chware.org/zhole/), we can also be found on various social media outlets.

**Please be sure to check the FAQs** before starting a new discussion, as we do not have the spare time to reply to every request for assistance.

- [Frequently Asked Questions](https://www.chware.org/zhole/)
- [Feature Requests](https://www.chware.org/zhole/)
- [Reddit](https://www.reddit.com/r/pihole/)
- [Twitter](https://twitter.com/The_Pi_hole)

-----

## Breakdown of Features

### [Faster-than-light Engine](https://www.chware.org/zhole/)

[FTLDNS](https://www.chware.org/zhole/) is a lightweight, purpose-built daemon used to provide statistics needed for the Web Interface, and its API can be easily integrated into your own projects. As the name implies, FTLDNS does this all _very quickly_!

Some of the statistics you can integrate include:

- Total number of domains being blocked
- Total number of DNS queries today
- Total number of ads blocked today
- Percentage of ads blocked
- Unique domains
- Queries forwarded (to your chosen upstream DNS server)
- Queries cached
- Unique clients

Access the API using:
- your browser: http://pi.hole/api/docs
- `curl`: `curl --connect-timeout 2 -ks "https://pi.hole/api/stats/summary" -H "Accept: application/json"`;
- the command line - examples: `zanhole api config/webserver/port` or `zanhole api stats/summary`.

### The Command-Line Interface

The [zanhole](https://www.chware.org/zhole/) command has all the functionality necessary to fully administer the Zan-hole, without the need for the Web Interface. It's fast, user-friendly, and auditable by anyone with an understanding of `bash`.

Some notable features include:

- [Allowlisting, Denylisting (fka Whitelisting, Blacklisting), and Regex](https://www.chware.org/zhole/)
- [Debugging utility](https://www.chware.org/zhole/)
- [Viewing the live log file](https://www.chware.org/zhole/)
- [Updating Ad Lists](https://www.chware.org/zhole/)
- [Querying Ad Lists for blocked domains](https://www.chware.org/zhole/)
- [Enabling and Disabling Zan-hole](https://www.chware.org/zhole/)
- ... and _many_ more!

You can read our [Core Feature Breakdown](https://www.chware.org/zhole/) for more information.

### The Web Interface Dashboard

This [optional dashboard](https://www.chware.org/zhole/) allows you to view stats, change settings, and configure your Zan-hole. It's the power of the Command Line Interface, with none of the learning curve!

Some notable features include:

- Mobile-friendly interface
- Password protection
- Detailed graphs and doughnut charts
- Top lists of domains and clients
- A filterable and sortable query log
- Long Term Statistics to view data over user-defined time ranges
- The ability to easily manage and configure Zan-hole features
- ... and all the main features of the Command Line Interface!

There are several ways to [access the dashboard](https://www.chware.org/zhole/):

1. `http://pi.hole/admin/` (when using Zan-hole as your DNS server)
2. `http://<IP_ADDRESS_OF_YOUR_ZAN_HOLE>/admin/`
