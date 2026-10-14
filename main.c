/*
 * Purpose: This is the main execution file. It will handle the command line arguments and read the file's logs, take care of the parsing, and output printing of the log data.
 * */

#include <stdio.h>
#include <stdlib.h>
#include "firewall_log.h"
#include <string.h>

int main(int argc, char *argv[]){
	if (argc < 2){			//Program will return failure if filename isn't entered
	printf("Missing log filename %s.\n", argv[0]);
	return EXIT_FAILURE;
	}

	firewall_log_t scanned_logs[MAX_LOGS];
	char raw_input[MAX_LOGS][LINE_LEN];
	int count = read_firewall_log(argv[1], raw_input);

	if (count <= 1){			 //First the program will execute the reading and collecting stage with read_firewall_log
		printf("File failed to open/read %s.\n", argv[1]);
		return EXIT_FAILURE;
	}
	printf("Successfully read firewall logs.");

	printf("Parsing firewall logs for new array...\n");					//parsing section for all items per entry.
	for (int i=0; i < count; i++){
		parse_log_line(raw_input[i], &scanned_logs[i]);
	}
	printf("Successfully put firewall logs into the new array.\n");
	printf("Printing the first firewall log...\n");
	print_log_struct(scanned_logs[0]);	//prints from the first index so it knows where to start.
	for (int i=0; i < count; i++){		//print section where if the destination IP is the targeted IP and the client's bytes reading is greater than 1000, then the function will return the following print statment.
		if (strcmp(scanned_logs[i].destination_ip, "10.0.0.1") == 0 && scanned_logs[i].client_bytes > 1000){
			printf("Destination IP: %s, Client bytes: %d\n", scanned_logs[i].destination_ip, scanned_logs[i].client_bytes);
		}	
	}
	return 0;



}



/*
Successfully read firewall logs.Parsing firewall logs for new array...
Successfully put firewall logs into the new array.
Printing the first firewall log...
log.start = 01:05:2021 05:19:27
destination.ip = 185.130.44.108, destination.host = ads.phish.org
source.ip = 10.189.90.64, source.host = u210820domain.corp.com
client.bytes = 260, server.bytes = 68, http.request.time = 85, http.response.time = 943
user.name = u210820
event.outcome = blocked, event.type = firewall, event.category = c2, event.action = threat_filter
[ymesfin@mason ~]$ exit
exit
Script done, file is output.txt*/
