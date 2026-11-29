n = int(input())
for i in range (1,n):
    if n % i == 0:
        count =+ 1
if count == 2:
    print("Prime number")
else :
    print("No")        