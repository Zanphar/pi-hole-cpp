<? --[[
*  Zan-hole: A black hole for Internet advertisements
*  (c) 2026 Pi-hole, LLC (https://pi-hole.net)
*  Network-wide ad blocking via your own hardware.
*
*  This file is copyright under the latest version of the EUPL.
*  Please see LICENSE file for your rights under this license.
--]]

mg.include('scripts/lua/header_authenticated.lp','r')
?>

<div class="row">
    <div class="col-md-6">
        <div class="box tool-box" id="tool-ping">
            <div class="box-header with-border">
                <h3 class="box-title"><i class="fa fa-fw fa-satellite-dish"></i> Ping</h3>
            </div>
            <div class="box-body">
                <p class="text-muted">Sends four echo requests to the host and reports whether it answers.</p>
                <form class="tool-form" data-tool="ping">
                    <div class="input-group">
                        <input class="form-control" name="host" placeholder="hostname or IP address" autocomplete="off" autocapitalize="off" spellcheck="false" required>
                        <span class="input-group-btn">
                            <button class="btn btn-primary" type="submit">Ping</button>
                        </span>
                    </div>
                </form>
                <pre class="tool-output" hidden></pre>
            </div>
        </div>
    </div>
    <div class="col-md-6">
        <div class="box tool-box" id="tool-tracert">
            <div class="box-header with-border">
                <h3 class="box-title"><i class="fa fa-fw fa-route"></i> Traceroute</h3>
            </div>
            <div class="box-body">
                <p class="text-muted">Shows the routers a packet passes on its way to the host.</p>
                <form class="tool-form" data-tool="tracert">
                    <div class="input-group">
                        <input class="form-control" name="host" placeholder="hostname or IP address" autocomplete="off" autocapitalize="off" spellcheck="false" required>
                        <span class="input-group-btn">
                            <button class="btn btn-primary" type="submit">Trace</button>
                        </span>
                    </div>
                </form>
                <pre class="tool-output" hidden></pre>
            </div>
        </div>
    </div>
</div>
<div class="row">
    <div class="col-md-6">
        <div class="box tool-box" id="tool-netstat">
            <div class="box-header with-border">
                <h3 class="box-title"><i class="fa fa-fw fa-plug"></i> Netstat</h3>
            </div>
            <div class="box-body">
                <p class="text-muted">Lists the open TCP and UDP sockets with the process that owns each one.</p>
                <form class="tool-form" data-tool="netstat">
                    <button class="btn btn-primary" type="submit">Show connections</button>
                </form>
                <pre class="tool-output" hidden></pre>
            </div>
        </div>
    </div>
    <div class="col-md-6">
        <div class="box tool-box" id="tool-whois">
            <div class="box-header with-border">
                <h3 class="box-title"><i class="fa fa-fw fa-address-card"></i> Whois</h3>
            </div>
            <div class="box-body">
                <p class="text-muted">Asks the domain registry who owns a domain or address block.</p>
                <form class="tool-form" data-tool="whois">
                    <div class="input-group">
                        <input class="form-control" name="host" placeholder="domain or IP address" autocomplete="off" autocapitalize="off" spellcheck="false" required>
                        <span class="input-group-btn">
                            <button class="btn btn-primary" type="submit">Look up</button>
                        </span>
                    </div>
                </form>
                <pre class="tool-output" hidden></pre>
            </div>
        </div>
    </div>
</div>
