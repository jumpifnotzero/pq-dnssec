import warnings

# dnspython imports its DSA support eagerly; cryptography warns that DSA is deprecated. We don't use DSA.
warnings.filterwarnings("ignore", message="DSA is deprecated")
