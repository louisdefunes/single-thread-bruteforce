#include <stdio.h>
#include <stdlib.h>
#include <crypt.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <string.h>


#define FILENAME "pass_hash"
#define ARRAY_SIZE(arr) (sizeof(arr) / sizeof((arr)[0]))
#define ALPHABET "0123456789abcdefghijklmnopqrstuvwxyz"
//#define ALPHABET "123qwe"
#define MIN_LEN 2
#define MAX_LEN 6

/* 
	Logika działania bruteforce
1. tworzenie kombinacji stringów
	a. definiujemy alfabet alph
	b. zmienna base jest rowna dlugosci alfabetu i sluzy do okreslania, czy miescimy sie w granicach indeksowania alfabetu
	c. memset ustawia wszystkie pozycje na pierwsza litere alfabetu. Ustawia MAX_LEN bajtów, ale z uwagi na s[len]='\0' w terminalu i crypt_r widzi sie tylko ciag znakow do pierwszego null terminatora. Null terminator ustawiamy na pozycji MIN_LEN i przesuwamy do pozycji MAX_LEN
	d. PĘTLA WHILE
		1. zmienna i określa, na której pozycji się znajdujemy. Zmienna len dekrementuje zmienną i, gdy wyjdziemy poza indeks (zmienna base), aby przechodzić przez wszytskie kombinacje znaków. W ten sposób przechodzimy przez przestrzeń klucza od prawej do lewej (optymalnie). 
		2. strchr znajduje pierwsze wystapienie danego znaku w zmiennej alph. Odejmujemy " - alph" zeby uzyskac bezwgledna wartosc pozycji danej litery w bloku pamieci
		3. i < 0 oznacza ze przeslismy przez wszystkie kombinacje dla danej dlugosci hasla, wiec powinnismy zwiekszyc len. Jezeli len jest wieksze niz MAX_LEN to przeszlismy przez cala przestrzen klucza bez znalezienia go.
	
*/  


struct crypt_data gen;
struct stat hash_stat;
char s[MAX_LEN + 1];


int brute_force(const char* alph, char *buff, int min, int max)
{
	gen.initialized = 0;
	int base = strlen(alph);

	int len = min;

	//ustaw pierwsze MAX_LEN bajtów pointowanych przez zmienną s na alph[0] a potem dodaj null terminator. Bajty po \0 są ignorowane, więc a\0aaa czytane jest jako "a"
	memset(s, alph[0], max);
	s[len] = '\0';

	while (len <= max) {
		printf("\rtrying: %s...", s);
		fflush(stdout);
		char *h = crypt_r(s, buff, &gen);
		
		if (strcmp(buff, h) == 0) {
			return 1;
		}

		int i = len - 1;
		while (i >= 0) {
			int pos = strchr(alph, s[i]) - alph;
			if (pos + 1 < base) {
				s[i] = alph[pos + 1];
				break;
			} else {
				s[i] = alph[0];
				i--;
			}
		}

		if (i < 0) {
			len++;
			memset(s, alph[0], len);
			s[len] = '\0';
		}
	}
	return 0;
}



/* 
 * Logika main
 * Aby zczytac hash zawarty w pliku FILENAME
	1. Otwieramy plik	 
	2. zczytujemy statystyki pliku (chodzi o st_size, czyli rozmiar w bajtach)
	3. tworzymy bufor o rozmiarze czytanego pliku
	4. dodajemy null pointer. Jest to potrzebne dla funkcji crypt_r, bez niej nie wykryje on poprawnie metody hashowania
	5. strcspn znajduje dlugosc stringa do pierwszego pojawienia się znaku '\n', a potem zamieniamy ten znak na null pointer

   Brute Force
	powyżej
*/  
int main(int argc, char *argv[])
{
	char *file = FILENAME;
	char *alphabet = ALPHABET;
	int m = MIN_LEN;
	int M = MAX_LEN;


	if (argc > 1 && strcmp(argv[1], "help") == 0) {
		printf("Usage: ./main [-f <hash_file>] [-a <custom_alphabet>] [-m MIN_LEN] [-M MAX_LEN]\nIf used without arguments, the program uses default values of:\nAlphabet: 0123456789abcdefghijklmnopqrstuvwxyz\nHash file: pass_hash\nMIN_LEN: 2\nMAX_LEN: 6\n");
		exit(EXIT_FAILURE);
	} else if (argc > 1) {
		for (int i = 1; i < argc; i++) {
			if (strcmp(argv[i], "-f") == 0) file = argv[++i];
			else if (strcmp(argv[i], "-a") == 0) alphabet = argv[++i];
			else if (strcmp(argv[i], "-m") == 0) m = atoi(argv[++i]);
			else if (strcmp(argv[i], "-M") == 0) M = atoi(argv[++i]);
		}
	}
	printf("Use ./main help to see usage guidelines.\n");
	if (m > M) {
		printf("Error: m is larger than M\n");
		exit(EXIT_FAILURE);
	}
	printf("file: %s\n", file);
	printf("alph: %s\n", alphabet);
	printf("min_len: %d\n", m);
	printf("max_len: %d\n", M);


	FILE *fp = fopen(file, "r");
	if (!fp) {
		perror("fopen");
		return EXIT_FAILURE;
	}

	if (stat(file, &hash_stat) == -1) {
		perror("fstat");
		exit(EXIT_FAILURE);
	}

	char buffer[hash_stat.st_size];
	size_t ret = fread(buffer, sizeof(*buffer), ARRAY_SIZE(buffer), fp);
	buffer[ret] = '\0';
	printf("\nREAD HASH: %s\n", buffer);

	fclose(fp);
	
	buffer[strcspn(buffer, "\n")] = '\0';

	/* przykład testowy (działa)	
	   char *input = "123qwe";

	   char *h = crypt_r(input, buffer, &gen);
	   printf("%s\n", h);
	   */

	int r = brute_force(alphabet, buffer, m, M);
	if (r) {
		printf("Password found!\nPassword is: %s\n", s);
	} else {
		printf("\nPassword not found in set keyspace\n");
	}
}
