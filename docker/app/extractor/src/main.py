import argparse
import logging
from binary_extractor import BinaryExtractor

# Set up logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

def main():
    parser = argparse.ArgumentParser(description="CodeQL extractor for binaries using ida-domain.")
    parser.add_argument('--file-list', required=True, help="Path to a file containing a list of source files to process.")
    parser.add_argument('--source-root', required=True, help="Absolute path to the source root.")
    parser.add_argument('--output-dir', required=True, help="Directory to write TRAP files to.")
    parser.add_argument('--source-archive-dir', required=True, help="Root directory of the source archive.")
    
    args = parser.parse_args()

    logging.info("Starting binary extractor...")
    
    with open(args.file_list, 'r') as f:
        for line in f:
            source_file = line.strip()
            if source_file:
                extractor = BinaryExtractor(source_file, args.source_root, args.source_archive_dir, args.output_dir)
                extractor.extract()

    logging.info("Extractor finished.")

if __name__ == '__main__':
    main()
