/*
 * Yoel Mesfin
 * This header file will define the structure, firewall_log_t, and store all 14 components. It will then execute the functions it needs to read, parse, and print the firewall data.*/

#ifndef FIREWALL_LOG_H
#define FIREWALL_LOG_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LINE_LEN 512
#define STR_SIZE 80
#define MAX_LOGS 500
		//Structure per each
typedef struct{
char log_start[STR_SIZE];
char destination_ip[STR_SIZE];
char destination_host[STR_SIZE];
char source_ip[STR_SIZE];
char source_host[STR_SIZE];
int client_bytes;
int server_bytes;
int http_request_time;
int http_response_time;
char user_name[STR_SIZE];
char event_outcome[STR_SIZE];
char event_type[STR_SIZE];
char event_category[STR_SIZE]; 
char event_action[STR_SIZE];
} firewall_log_t;
										//Declarations zone
int read_firewall_log(const char *filepath, char logs[][LINE_LEN]);
void parse_log_line(char *line, firewall_log_t *data);
void print_log_struct(firewall_log_t data);

#endif
