from routemox import ondemand, web

web.serve(web.make(), ondemand.given_socket())
