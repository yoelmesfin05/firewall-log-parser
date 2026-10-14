/*
 * Yoel Mesfin
 * Purpose: The aim of this file is to define the logic of the prototype functions--serving as the workhouse side of the functions that handle the data.
 * */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "firewall_log.h"


int read_firewall_log(const char *filepath, char logs[][LINE_LEN]){

	FILE *fptr;
	fptr = fopen(filepath, "r");
	if (fptr == NULL){			//This if-block will run if the file cannot be found (by returning NULL).
		printf("The file: '%s' wouldn't open.\n", filepath);
		return 1;
	}
	
	int i;
	i = 0;		//Start the counter, as the array should start at the first point of entry.
	while (i < MAX_LOGS && fgets(logs[i], LINE_LEN, fptr) != NULL){
		i++;	//Moves to the next log to repeat the recollection of each file's exact value, row address, and size.
	}
	
	fclose(fptr);	//Close the file after the terminating condition, NULL, is met.
	return i;	//Returning 0 just returns success, returning i returns the count.
}
void parse_log_line(char *line, firewall_log_t *data){			//each instance of %79[^'] is used to scan the first 79 character and then stop at the single quotation mark. %d is for the integer values.
sscanf(line, "{'log.start': '%79[^']', 'destination.ip': '%79[^']', 'destination.host': '%79[^']', 'source.ip': '%79[^']', 'source.host': '%79[^']', 'client.bytes': '%d', 'server.bytes': '%d', 'http.request.time': '%d', 'http.response.time': '%d', 'user.name': '%79[^']', 'event.outcome': '%79[^']', 'event.type': '%79[^']', 'event.category': '%79[^']', 'event.action': '%79[^']'}", data->log_start, data->destination_ip, data->destination_host, data->source_ip, data->source_host, &data->client_bytes, &data->server_bytes, &data->http_request_time, &data->http_response_time, data->user_name, data->event_outcome, data->event_type, data->event_category, data->event_action);
}

void print_log_struct(firewall_log_t data){
							//Printing zone!
printf("log.start = %s\n", data.log_start);
printf("destination.ip = %s, destination.host = %s\n", data.destination_ip, data.destination_host);
printf("source.ip = %s, source.host = %s\n", data.source_ip, data.source_host);
printf("client.bytes = %d, server.bytes = %d, http.request.time = %d, http.response.time = %d\n", data.client_bytes, data.server_bytes, data.http_request_time, data.http_response_time);
printf("user.name = %s\n", data.user_name);
printf("event.outcome = %s, event.type = %s, event.category = %s, event.action = %s\n", data.event_outcome, data.event_type, data.event_category, data.event_action);
}


