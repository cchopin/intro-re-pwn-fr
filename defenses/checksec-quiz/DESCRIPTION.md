Trois petits programmes se trouvent dans `/challenge` : `mystery-a`, `mystery-b` et `mystery-c`. Chacun a été compilé avec un ensemble différent de **protections** (des mécanismes qui rendent les bogues mémoire plus difficiles à exploiter).

Déterminer quelles protections possède chaque programme, puis lancer `/challenge/checksec-quiz` et répondre à ses douze questions : pour chaque programme, **NX** est-il activé, utilise-t-il un **canari de pile (stack canary)**, est-il **PIE**, et quel niveau de **RELRO** a-t-il (aucun, partiel ou complet, soit none, partial ou full) ? Si toutes les réponses sont justes, le quiz affiche le flag.

Il n'y a aucun bogue à exploiter ici. Ce défi consiste à lire les protections d'un programme avant de planifier une attaque.
