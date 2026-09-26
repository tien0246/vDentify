TEXBIN := /Library/TeX/texbin
PDFLATEX := $(TEXBIN)/pdflatex -interaction=nonstopmode
BIBER := $(TEXBIN)/biber

.PHONY: all quick clean

all:
	$(PDFLATEX) main.tex
	$(BIBER) main
	$(PDFLATEX) main.tex
	$(PDFLATEX) main.tex

quick:
	$(PDFLATEX) main.tex

clean:
	rm -f main.aux main.bbl main.bcf main.blg main.lof main.log main.lol \
	      main.lot main.out main.run.xml main.toc main.acr
